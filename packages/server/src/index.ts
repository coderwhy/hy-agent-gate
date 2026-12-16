import { serve } from "@hono/node-server";
import { loadConfig } from "./config.js";
import { createStorage } from "./storage/index.js";
import { GateEventBus } from "./services/events.js";
import { RevocationGuard } from "./services/revocation.js";
import { SecretVaultService } from "./services/vault.js";
import { NotificationDispatcher } from "./services/notifications.js";
import { WebAuthnService } from "./auth/webauthn.js";
import { AdminAuthService } from "./auth/admin.js";
import { createApp } from "./app.js";

async function main() {
  const config = loadConfig();
  const storage = createStorage(config.databaseUrl);
  await storage.init();

  const events = new GateEventBus();
  const revocation = new RevocationGuard(storage, {
    failClosedMs: config.revocationFailClosedMs,
  });
  await revocation.syncNow();
  revocation.startBackgroundSync();

  const vault = new SecretVaultService(storage, config.masterKey);
  const seeded = await vault.seedFromEnv();

  const notifications = new NotificationDispatcher(config, storage, events);
  const seededChannels = await notifications.seedFromEnv();
  notifications.start();

  const webauthn = new WebAuthnService(config, storage);
  const adminAuth = new AdminAuthService(config);

  const app = createApp({
    config,
    storage,
    events,
    revocation,
    vault,
    notifications,
    webauthn,
    adminAuth,
  });

  const server = serve({
    fetch: app.fetch,
    port: config.port,
    hostname: config.host,
  });

  console.log(`\n[hy-agent-gate] listening on http://${config.host}:${config.port}`);
  console.log(`[hy-agent-gate] public URL : ${config.publicUrl}`);
  console.log(`[hy-agent-gate] WebAuthn RP: ${config.rpId} (origin: ${config.origin})`);
  console.log(`[hy-agent-gate] MCP URL    : ${config.publicUrl}/mcp`);
  console.log(`[hy-agent-gate] Bootstrap  : curl -fsSL ${config.publicUrl}/bootstrap.sh | sh`);
  if (seeded > 0) {
    console.log(`[hy-agent-gate] seeded ${seeded} upstream provider secret(s) from environment`);
  }
  if (seededChannels > 0) {
    console.log(`[hy-agent-gate] seeded ${seededChannels} IM notification channel(s) from environment`);
  }
  const passkeys = await storage.listPasskeys();
  if (passkeys.length === 0) {
    console.log(`[hy-agent-gate] FIRST-RUN BOOTSTRAP TOKEN: ${config.adminBootstrapToken}`);
    console.log(`[hy-agent-gate] Open ${config.publicUrl} to sign in and register your Touch ID / Passkey.`);
  }

  const shutdown = async () => {
    console.log("\n[hy-agent-gate] shutting down gracefully...");
    notifications.stop();
    revocation.stop();
    server.close();
    await storage.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  console.error("[hy-agent-gate] fatal startup error:", err);
  process.exit(1);
});
