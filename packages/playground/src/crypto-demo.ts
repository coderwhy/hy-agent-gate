/**
 * Pure-browser Web Crypto & WebAuthn engine for the interactive Playground.
 * - Real SHA-256 canonical intent hashing
 * - Real asymmetric JWT signing/verification (Ed25519 with ECDSA P-256 automatic fallback for older Safari)
 * - Optional real browser WebAuthn Touch ID / Face ID / Windows Hello biometric assertion (works on github.io HTTPS & localhost)
 */

export interface PlaygroundIntent {
  grantId: string;
  agentName: string;
  environmentId: string;
  mode: "cloud-first-party" | "sandbox" | "ci-oidc";
  providers: string[];
  scopes: string[];
  reason: string;
  ttlSeconds: number;
  maxUsd: number;
}

export interface SignedJwtBundle {
  token: string;
  alg: string;
  payload: Record<string, unknown>;
}

const CHECK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function encodeUtf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function randomHex(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function generateCheckCode(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const chars = [...bytes].map((b) => CHECK_ALPHABET[b % CHECK_ALPHABET.length]);
  return `${chars.slice(0, 3).join("")}-${chars.slice(3, 6).join("")}`;
}

export async function sha256Hex(text: string): Promise<{ hex: string; bytes: Uint8Array }> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encodeUtf8(text) as BufferSource));
  const hex = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
  return { hex, bytes: digest };
}

export async function hashCanonicalIntent(intent: PlaygroundIntent): Promise<{ hex: string; challengeBytes: Uint8Array }> {
  const canonical = JSON.stringify({
    agentName: intent.agentName,
    environmentId: intent.environmentId,
    grantId: intent.grantId,
    maxUsd: Number(intent.maxUsd.toFixed(4)),
    mode: intent.mode,
    providers: [...intent.providers].sort(),
    reason: intent.reason.trim(),
    scopes: [...intent.scopes].sort(),
    ttlSeconds: intent.ttlSeconds,
  });
  const { hex, bytes } = await sha256Hex(canonical);
  return { hex, challengeBytes: bytes };
}

interface SigningKeyState {
  alg: "EdDSA" | "ES256";
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  kid: string;
}

let cachedKeyState: SigningKeyState | null = null;

async function getSigningKeys(): Promise<SigningKeyState> {
  if (cachedKeyState) return cachedKeyState;
  const kid = `hy_${randomHex(6)}`;
  try {
    const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    cachedKeyState = { alg: "EdDSA", privateKey: kp.privateKey, publicKey: kp.publicKey, kid };
    return cachedKeyState;
  } catch {
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    cachedKeyState = { alg: "ES256", privateKey: kp.privateKey, publicKey: kp.publicKey, kid };
    return cachedKeyState;
  }
}

export async function signPlaygroundGrantJwt(
  intent: PlaygroundIntent,
  requestHash: string,
): Promise<SignedJwtBundle> {
  const ks = await getSigningKeys();
  const nowSec = Math.floor(Date.now() / 1000);
  const header = { alg: ks.alg, typ: "JWT", kid: ks.kid };
  const payload = {
    iss: window.location.origin,
    sub: `agent:${intent.agentName}:${intent.environmentId}`,
    aud: "hy-agent-gate-proxy",
    jti: intent.grantId,
    iat: nowSec,
    exp: nowSec + intent.ttlSeconds,
    env_id: intent.environmentId,
    agent_name: intent.agentName,
    mode: intent.mode,
    providers: intent.providers,
    scopes: intent.scopes,
    max_usd: intent.maxUsd,
    req_hash: requestHash,
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer:hy-agent-gate",
  };
  const h = toBase64Url(encodeUtf8(JSON.stringify(header)));
  const p = toBase64Url(encodeUtf8(JSON.stringify(payload)));
  const signingInput = encodeUtf8(`${h}.${p}`);

  const sigBuf =
    ks.alg === "EdDSA"
      ? await crypto.subtle.sign({ name: "Ed25519" }, ks.privateKey, signingInput as BufferSource)
      : await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          ks.privateKey,
          signingInput as BufferSource,
        );

  const s = toBase64Url(new Uint8Array(sigBuf));
  return { token: `ag_${h}.${p}.${s}`, alg: ks.alg, payload };
}

export async function verifyPlaygroundJwt(rawToken: string): Promise<boolean> {
  const ks = await getSigningKeys();
  const clean = rawToken.startsWith("ag_") ? rawToken.slice(3) : rawToken;
  const parts = clean.split(".");
  if (parts.length !== 3) return false;
  const signingInput = encodeUtf8(`${parts[0]}.${parts[1]}`);
  const b64 = parts[2].replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const sig = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) sig[i] = bin.charCodeAt(i);

  try {
    return ks.alg === "EdDSA"
      ? await crypto.subtle.verify({ name: "Ed25519" }, ks.publicKey, sig, signingInput as BufferSource)
      : await crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-256" },
          ks.publicKey,
          sig,
          signingInput as BufferSource,
        );
  } catch {
    return false;
  }
}

export function isWebAuthnAvailable(): boolean {
  return (
    typeof window !== "undefined" &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator.credentials?.create === "function"
  );
}

let demoCredentialId: ArrayBuffer | null = null;

/**
 * Triggers a genuine platform WebAuthn biometric prompt (Mac Touch ID / Windows Hello / iPhone Face ID)
 * bound to the exact SHA-256 intent hash right inside the browser!
 */
export async function performRealBrowserPasskeySign(challengeBytes: Uint8Array): Promise<{
  credentialIdShort: string;
  authenticatorDataBytes: number;
}> {
  if (!isWebAuthnAvailable()) {
    throw new Error("当前浏览器环境不支持原生 WebAuthn（需 HTTPS 或 localhost）");
  }
  const rpId = window.location.hostname || "localhost";

  // First time in this tab: register an ephemeral demo platform passkey so Touch ID prompts cleanly
  if (!demoCredentialId) {
    const userId = new Uint8Array(16);
    crypto.getRandomValues(userId);
    const created = (await navigator.credentials.create({
      publicKey: {
        rp: { name: "hy-agent-gate Playground", id: rpId },
        user: { id: userId, name: "demo-owner", displayName: "Playground Approver" },
        challenge: challengeBytes as BufferSource,
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: "platform",
          userVerification: "required",
        },
        timeout: 60_000,
      },
    })) as PublicKeyCredential | null;

    if (!created) throw new Error("已取消生物识别验证");
    demoCredentialId = created.rawId;
    const resp = created.response as AuthenticatorAttestationResponse;
    return {
      credentialIdShort: created.id.slice(0, 14),
      authenticatorDataBytes: resp.attestationObject.byteLength,
    };
  }

  // Subsequent approvals: assert directly against the registered Touch ID / Passkey with the exact intent challenge
  const assertion = (await navigator.credentials.get({
    publicKey: {
      rpId,
      challenge: challengeBytes as BufferSource,
      allowCredentials: [{ type: "public-key", id: demoCredentialId }],
      userVerification: "required",
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) throw new Error("已取消生物识别验证");
  const resp = assertion.response as AuthenticatorAssertionResponse;
  return {
    credentialIdShort: assertion.id.slice(0, 14),
    authenticatorDataBytes: resp.signature.byteLength,
  };
}
