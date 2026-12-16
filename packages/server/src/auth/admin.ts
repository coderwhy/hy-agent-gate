import crypto from "node:crypto";
import type { Context } from "hono";
import { getCookie, setCookie, deleteCookie } from "hono/cookie";
import { base64UrlDecode, base64UrlEncode, timingSafeStringEqual } from "@hy-agent-gate/core";
import type { ServerConfig } from "../config.js";

const SESSION_COOKIE = "ag_admin_session";

interface SessionPayload {
  owner: string;
  method: "passkey" | "bootstrap";
  exp: number;
}

export class AdminAuthService {
  private secretKey: Buffer;

  constructor(private config: ServerConfig) {
    this.secretKey = Buffer.from(
      crypto.hkdfSync(
        "sha256",
        Buffer.from(config.masterKey, "utf8"),
        Buffer.from("hy-agent-gate-session-v1"),
        Buffer.from("hmac-sha256"),
        32,
      ),
    );
  }

  issueSessionToken(owner: string, method: "passkey" | "bootstrap", ttlSeconds = 12 * 3600): string {
    const payload: SessionPayload = {
      owner,
      method,
      exp: Math.floor(Date.now() / 1000) + ttlSeconds,
    };
    const encoded = base64UrlEncode(JSON.stringify(payload));
    const sig = base64UrlEncode(
      crypto.createHmac("sha256", this.secretKey).update(encoded).digest(),
    );
    return `${encoded}.${sig}`;
  }

  verifySessionToken(token: string): SessionPayload | null {
    const parts = token.split(".");
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expected = base64UrlEncode(
      crypto.createHmac("sha256", this.secretKey).update(encoded).digest(),
    );
    if (!timingSafeStringEqual(sig, expected)) return null;
    try {
      const payload = JSON.parse(base64UrlDecode(encoded).toString("utf8")) as SessionPayload;
      if (payload.exp <= Math.floor(Date.now() / 1000)) return null;
      return payload;
    } catch {
      return null;
    }
  }

  setSessionCookie(c: Context, owner: string, method: "passkey" | "bootstrap"): void {
    const token = this.issueSessionToken(owner, method);
    const isHttps = this.config.publicUrl.startsWith("https://");
    setCookie(c, SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: "Strict",
      secure: isHttps,
      path: "/",
      maxAge: 12 * 3600,
    });
  }

  clearSessionCookie(c: Context): void {
    deleteCookie(c, SESSION_COOKIE, { path: "/" });
  }

  authenticateRequest(c: Context): { owner: string; method: "passkey" | "bootstrap" } | null {
    const authHeader = c.req.header("authorization") || "";
    if (authHeader.startsWith("Bearer ")) {
      const candidate = authHeader.slice(7).trim();
      if (timingSafeStringEqual(candidate, this.config.adminBootstrapToken)) {
        return { owner: "admin-token", method: "bootstrap" };
      }
    }

    const cookieVal = getCookie(c, SESSION_COOKIE);
    if (cookieVal) {
      const parsed = this.verifySessionToken(cookieVal);
      if (parsed) {
        return { owner: parsed.owner, method: parsed.method };
      }
    }

    return null;
  }
}
