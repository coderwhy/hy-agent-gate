import fs from "node:fs";
import path from "node:path";
import { Hono } from "hono";
import type { AppDeps } from "./deps.js";
import { createGrantsRouter } from "./routes/grants.js";
import { createProxyRouter } from "./routes/proxy.js";
import { createOidcCiRouter } from "./routes/oidc-ci.js";
import { createAdminRoutes } from "./routes/admin.js";
import { createMcpRouter } from "./routes/mcp.js";

export function createApp(deps: AppDeps): Hono {
  const app = new Hono();

  // Security headers on every response
  app.use("*", async (c, next) => {
    await next();
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "no-referrer");
  });

  // Healthcheck
  app.get("/health", (c) =>
    c.json({
      ok: true,
      service: "hy-agent-gate",
      version: "0.1.0",
      publicUrl: deps.config.publicUrl,
      rpId: deps.config.rpId,
    }),
  );

  // Well-known OIDC / JWKS / discovery endpoints (WAG & JWT verifier friendly)
  app.get("/.well-known/jwks.json", (c) =>
    c.json({ keys: [deps.config.signingKeyPair.jwkPublic] }),
  );

  app.get("/.well-known/hy-agent-gate.json", (c) =>
    c.json({
      issuer: deps.config.publicUrl,
      jwks_uri: `${deps.config.publicUrl}/.well-known/jwks.json`,
      grants_endpoint: `${deps.config.publicUrl}/v1/grants`,
      ci_token_endpoint: `${deps.config.publicUrl}/v1/ci/token`,
      proxy_base: `${deps.config.publicUrl}/proxy`,
      mcp_endpoint: `${deps.config.publicUrl}/mcp`,
      bootstrap_script: `${deps.config.publicUrl}/bootstrap.sh`,
      cli_download: `${deps.config.publicUrl}/cli/hy-agent-gate.mjs`,
      grant_types_supported: ["urn:ietf:params:oauth:grant-type:jwt-bearer:hy-agent-gate"],
    }),
  );

  // Serve standardized cloud bootstrap script & standalone zero-dependency CLI directly from gateway!
  // This lets ANY cloud sandbox (Claude Projects, Codex Cloud, E2B, Daytona, Docker) bootstrap with one curl.
  app.get("/bootstrap.sh", (c) => {
    const scriptPath = path.join(deps.config.cliDistDir, "scripts/cloud-bootstrap.sh");
    if (!fs.existsSync(scriptPath)) {
      return c.text("# bootstrap script not found\n", 404);
    }
    const raw = fs.readFileSync(scriptPath, "utf8").replaceAll("__HY_AGENT_GATE_URL__", deps.config.publicUrl);
    return c.text(raw, 200, { "Content-Type": "text/x-shellscript; charset=utf-8" });
  });

  app.get("/cli/hy-agent-gate.mjs", (c) => {
    const cliPath = path.join(deps.config.cliDistDir, "bin/hy-agent-gate.mjs");
    if (!fs.existsSync(cliPath)) {
      return c.text("// CLI not found\n", 404);
    }
    return c.text(fs.readFileSync(cliPath, "utf8"), 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  // Core API & Proxy routes
  app.route("/v1/grants", createGrantsRouter(deps));
  app.route("/v1/ci", createOidcCiRouter(deps));
  app.route("/v1/admin", createAdminRoutes(deps));
  app.route("/proxy", createProxyRouter(deps));
  app.route("/mcp", createMcpRouter(deps));

  // Serve Desktop Web Approval Console (single-origin with WebAuthn!)
  const MIME_TYPES: Record<string, string> = {
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".json": "application/json; charset=utf-8",
    ".ico": "image/x-icon",
  };

  if (fs.existsSync(deps.config.webDistDir)) {
    const resolvedRoot = path.resolve(deps.config.webDistDir);
    app.get("/assets/*", (c) => {
      const rel = c.req.path.replace(/^\/+/, "");
      const filePath = path.resolve(resolvedRoot, rel);
      if (!filePath.startsWith(resolvedRoot + path.sep) || !fs.existsSync(filePath)) {
        return c.text("Not Found", 404);
      }
      const ext = path.extname(filePath).toLowerCase();
      return new Response(fs.readFileSync(filePath), {
        headers: {
          "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
          "Cache-Control": "public, max-age=31536000, immutable",
        },
      });
    });

    app.get("*", (c) => {
      const indexHtml = path.join(resolvedRoot, "index.html");
      if (fs.existsSync(indexHtml)) {
        return c.html(fs.readFileSync(indexHtml, "utf8"));
      }
      return c.text("hy-agent-gate server running. Build @hy-agent-gate/web to enable desktop console.", 200);
    });
  } else {
    app.get("/", (c) =>
      c.text("hy-agent-gate server running. Run `pnpm build` to serve the Desktop Web Console.", 200),
    );
  }

  return app;
}
