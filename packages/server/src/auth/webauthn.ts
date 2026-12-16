import crypto from "node:crypto";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { base64UrlDecode, base64UrlEncode, generateId, hashGrantIntent, type GrantRecord, type PasskeyRecord } from "@hy-agent-gate/core";
import type { ServerConfig } from "../config.js";
import type { StorageAdapter } from "../storage/index.js";

interface PendingChallenge {
  challenge: string;
  purpose: "register" | "login" | "approve";
  grantId?: string;
  ownerName?: string;
  deviceName?: string;
  expiresAtMs: number;
}

export class WebAuthnService {
  private challenges = new Map<string, PendingChallenge>();

  constructor(
    private config: ServerConfig,
    private storage: StorageAdapter,
  ) {}

  private pruneExpired(): void {
    const now = Date.now();
    for (const [k, v] of this.challenges.entries()) {
      if (v.expiresAtMs <= now) this.challenges.delete(k);
    }
  }

  async beginRegistration(ownerName: string, deviceName: string) {
    this.pruneExpired();
    const existing = await this.storage.listPasskeys();
    const options = await generateRegistrationOptions({
      rpName: this.config.rpName,
      rpID: this.config.rpId,
      userName: ownerName,
      userDisplayName: ownerName,
      attestationType: "none",
      excludeCredentials: existing.map((p) => ({
        id: p.credentialId,
        transports: p.transports as AuthenticatorTransportFuture[],
      })),
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
    });

    const challengeId = generateId("ch");
    this.challenges.set(challengeId, {
      challenge: options.challenge,
      purpose: "register",
      ownerName,
      deviceName,
      expiresAtMs: Date.now() + 5 * 60 * 1000,
    });

    return { challengeId, options };
  }

  async finishRegistration(challengeId: string, response: RegistrationResponseJSON): Promise<PasskeyRecord> {
    this.pruneExpired();
    const pending = this.challenges.get(challengeId);
    if (!pending || pending.purpose !== "register") {
      throw new Error("Registration challenge expired or invalid");
    }
    this.challenges.delete(challengeId);

    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: pending.challenge,
      expectedOrigin: this.config.origin,
      expectedRPID: this.config.rpId,
      requireUserVerification: true,
    });

    if (!verification.verified || !verification.registrationInfo) {
      throw new Error("Passkey registration verification failed");
    }

    const { credential } = verification.registrationInfo;
    const record: PasskeyRecord = {
      id: generateId("pk"),
      credentialId: credential.id,
      publicKeyB64: base64UrlEncode(credential.publicKey),
      counter: credential.counter,
      transports: (response.response.transports ?? []) as string[],
      deviceName: pending.deviceName || "Desktop Passkey",
      ownerName: pending.ownerName || "Owner",
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
    };
    await this.storage.savePasskey(record);
    return record;
  }

  async beginLogin() {
    this.pruneExpired();
    const passkeys = await this.storage.listPasskeys();
    if (passkeys.length === 0) {
      throw new Error("No passkeys registered yet");
    }

    const options = await generateAuthenticationOptions({
      rpID: this.config.rpId,
      userVerification: "required",
      allowCredentials: passkeys.map((p) => ({
        id: p.credentialId,
        transports: p.transports as AuthenticatorTransportFuture[],
      })),
    });

    const challengeId = generateId("ch");
    this.challenges.set(challengeId, {
      challenge: options.challenge,
      purpose: "login",
      expiresAtMs: Date.now() + 5 * 60 * 1000,
    });

    return { challengeId, options };
  }

  async finishLogin(challengeId: string, response: AuthenticationResponseJSON): Promise<PasskeyRecord> {
    this.pruneExpired();
    const pending = this.challenges.get(challengeId);
    if (!pending || pending.purpose !== "login") {
      throw new Error("Login challenge expired or invalid");
    }
    this.challenges.delete(challengeId);

    return this.verifyAssertion(pending.challenge, response);
  }

  /**
   * Cryptographically binds the WebAuthn challenge to the exact canonical hash
   * of the grant request + a random nonce so Touch ID signs THIS exact request.
   */
  async beginGrantApproval(grant: GrantRecord) {
    this.pruneExpired();
    const passkeys = await this.storage.listPasskeys();
    if (passkeys.length === 0) {
      throw new Error("No passkeys registered. Register a Touch ID / Passkey first.");
    }

    const intentHash = hashGrantIntent(grant).hex;
    const nonce = crypto.randomBytes(12).toString("hex");
    const boundChallenge = base64UrlEncode(
      crypto.createHash("sha256").update(`hy-agent-gate:approve:${intentHash}:${nonce}`).digest(),
    );

    const options = await generateAuthenticationOptions({
      rpID: this.config.rpId,
      challenge: boundChallenge,
      userVerification: "required",
      allowCredentials: passkeys.map((p) => ({
        id: p.credentialId,
        transports: p.transports as AuthenticatorTransportFuture[],
      })),
    });

    const challengeId = generateId("ch");
    this.challenges.set(challengeId, {
      challenge: options.challenge,
      purpose: "approve",
      grantId: grant.grantId,
      expiresAtMs: Date.now() + 5 * 60 * 1000,
    });

    return { challengeId, intentHash, options };
  }

  async finishGrantApproval(
    grantId: string,
    challengeId: string,
    response: AuthenticationResponseJSON,
  ): Promise<PasskeyRecord> {
    this.pruneExpired();
    const pending = this.challenges.get(challengeId);
    if (!pending || pending.purpose !== "approve" || pending.grantId !== grantId) {
      throw new Error("Approval challenge expired, mismatched, or already consumed");
    }
    this.challenges.delete(challengeId);

    return this.verifyAssertion(pending.challenge, response);
  }

  private async verifyAssertion(expectedChallenge: string, response: AuthenticationResponseJSON): Promise<PasskeyRecord> {
    const passkey = await this.storage.getPasskeyByCredentialId(response.id);
    if (!passkey) {
      throw new Error("Unknown passkey credential");
    }

    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge,
      expectedOrigin: this.config.origin,
      expectedRPID: this.config.rpId,
      requireUserVerification: true,
      credential: {
        id: passkey.credentialId,
        publicKey: new Uint8Array(base64UrlDecode(passkey.publicKeyB64)),
        counter: passkey.counter,
        transports: passkey.transports as AuthenticatorTransportFuture[],
      },
    });

    if (!verification.verified) {
      throw new Error("Passkey signature verification failed");
    }

    const now = new Date().toISOString();
    await this.storage.updatePasskeyCounter(
      passkey.credentialId,
      verification.authenticationInfo.newCounter,
      now,
    );
    return {
      ...passkey,
      counter: verification.authenticationInfo.newCounter,
      lastUsedAt: now,
    };
  }
}
