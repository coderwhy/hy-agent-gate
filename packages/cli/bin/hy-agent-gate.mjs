#!/usr/bin/env node
/**
 * hy-agent-gate CLI — Zero-dependency client for cloud coding agents & sandboxes.
 * Supports:
 *   hy-agent-gate request  — Request a short-lived grant and optionally wait for approval
 *   hy-agent-gate env      — Wait for approval and emit `export VAR=...` lines to stdout
 *   hy-agent-gate run      — Inject short-lived proxy env into child command and auto-revoke on exit
 *   hy-agent-gate ci-token — Exchange a GitHub/GitLab OIDC JWT for a deploy token
 *   hy-agent-gate revoke   — Revoke an active grant token
 *   hy-agent-gate mcp      — Stdio-to-HTTP MCP bridge for stdio-only MCP clients
 */

import { spawn } from "node:child_process";
import os from "node:os";
import readline from "node:readline";

function parseArgs(argv) {
  const args = argv.slice(2);
  const sepIdx = args.indexOf("--");
  const mainArgs = sepIdx === -1 ? args : args.slice(0, sepIdx);
  const passThrough = sepIdx === -1 ? [] : args.slice(sepIdx + 1);

  const cmd = mainArgs[0] || "help";
  const flags = {};
  const positional = [];

  for (let i = 1; i < mainArgs.length; i++) {
    const a = mainArgs[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = mainArgs[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    } else {
      positional.push(a);
    }
  }
  return { cmd, flags, positional, passThrough };
}

function getGateUrl(flags) {
  const url = String(flags.gate || process.env.HY_AGENT_GATE_URL || "").replace(/\/+$/, "");
  if (!url) {
    console.error("Error: --gate <url> or HY_AGENT_GATE_URL is required.");
    process.exit(1);
  }
  return url;
}

function shellEscape(val) {
  return `'${String(val).replaceAll("'", "'\\''")}'`;
}

async function pollUntilResolved(gateUrl, grantId, timeoutSec = 600) {
  const deadline = Date.now() + timeoutSec * 1000;
  while (Date.now() < deadline) {
    const res = await fetch(`${gateUrl}/v1/grants/${encodeURIComponent(grantId)}`);
    if (!res.ok) {
      throw new Error(`Poll failed: HTTP ${res.status}`);
    }
    const data = await res.json();
    const status = data.grant?.status;
    if (status === "approved" && data.token) {
      return data;
    }
    if (status === "rejected" || status === "revoked" || status === "expired") {
      throw new Error(`Grant ${grantId} ended with status: ${status}`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for approval of grant ${grantId}`);
}

async function createGrantRequest(gateUrl, flags) {
  const providers = String(flags.providers || flags.provider || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (providers.length === 0) {
    throw new Error("--providers <comma-list> is required (e.g. openai,deepseek)");
  }
  const scopes = flags.scopes
    ? String(flags.scopes).split(",").map((s) => s.trim()).filter(Boolean)
    : ["llm:infer"];
  const payload = {
    agentName: String(flags.agent || process.env.AGENT_NAME || "coding-agent"),
    environmentId: String(flags["env-id"] || process.env.AGENT_ENV_ID || `${os.hostname()}-${process.pid}`),
    mode: String(flags.mode || "sandbox"),
    providers,
    scopes,
    reason: String(flags.reason || "Cloud coding session"),
    ttlSeconds: Number(flags.ttl || 14400),
    maxUsd: Number(flags["max-usd"] || 5),
  };

  const res = await fetch(`${gateUrl}/v1/grants`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

async function revokeGrant(gateUrl, grantId, token) {
  await fetch(`${gateUrl}/v1/grants/${encodeURIComponent(grantId)}/revoke`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ reason: "Auto-revoked on command exit" }),
  }).catch(() => {});
}

async function runMcpStdioBridge(gateUrl) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const res = await fetch(`${gateUrl}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: trimmed,
      });
      const text = await res.text();
      if (text.trim()) {
        process.stdout.write(`${text.trim()}\n`);
      }
    } catch (err) {
      let id = null;
      try {
        id = JSON.parse(trimmed).id ?? null;
      } catch {}
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id,
          error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
        })}\n`,
      );
    }
  }
}

async function main() {
  const { cmd, flags, passThrough } = parseArgs(process.argv);

  if (cmd === "help" || cmd === "--help" || cmd === "-h") {
    console.log(`hy-agent-gate CLI v0.1.0 — Zero-trust secret proxy client

Commands:
  request  --gate <url> --providers <list> --reason <text> [--max-usd 5] [--ttl 14400] [--wait]
  env      --gate <url> --providers <list> --reason <text> [--max-usd 5] [--ttl 14400]
  run      --gate <url> --providers <list> --reason <text> [--keep] -- <command...>
  ci-token --gate <url> --oidc-jwt <jwt> [--providers cloudflare] [--scopes cloudflare:workers:deploy]
  revoke   --gate <url> --grant <grantId> --token <token>
  mcp      --gate <url>   (stdio-to-HTTP MCP bridge)
`);
    return;
  }

  const gateUrl = getGateUrl(flags);

  if (cmd === "mcp") {
    await runMcpStdioBridge(gateUrl);
    return;
  }

  if (cmd === "revoke") {
    const grantId = String(flags.grant || "");
    const token = String(flags.token || process.env.HY_AGENT_GATE_TOKEN || "");
    if (!grantId || !token) throw new Error("--grant and --token are required");
    await revokeGrant(gateUrl, grantId, token);
    console.log(JSON.stringify({ revoked: true, grantId }));
    return;
  }

  if (cmd === "ci-token") {
    const oidcToken = String(flags["oidc-jwt"] || process.env.OIDC_JWT || "");
    if (!oidcToken) throw new Error("--oidc-jwt is required");
    const providers = flags.providers ? String(flags.providers).split(",").map((s) => s.trim()) : undefined;
    const scopes = flags.scopes ? String(flags.scopes).split(",").map((s) => s.trim()) : undefined;
    const res = await fetch(`${gateUrl}/v1/ci/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ oidcToken, providers, scopes, reason: flags.reason }),
    });
    const init = await res.json();
    if (!res.ok) throw new Error(init.error || `HTTP ${res.status}`);

    let resolved = init;
    if (init.status === "pending") {
      console.error(`[hy-agent-gate] Waiting for desktop Passkey approval (${init.checkCode}): ${init.approvalUrl}`);
      resolved = await pollUntilResolved(gateUrl, init.grantId, Number(flags.timeout || 900));
    }

    const envMap = resolved.env || {};
    for (const [k, v] of Object.entries(envMap)) {
      console.log(`export ${k}=${shellEscape(v)}`);
    }
    return;
  }

  if (cmd === "request") {
    const created = await createGrantRequest(gateUrl, flags);
    if (!flags.wait) {
      console.log(JSON.stringify(created, null, 2));
      return;
    }
    console.error(`[hy-agent-gate] Approve [${created.checkCode}]: ${created.approvalUrl}`);
    const approved = await pollUntilResolved(gateUrl, created.grantId, Number(flags.timeout || 600));
    console.log(JSON.stringify({ grantId: created.grantId, token: approved.token, env: approved.env }, null, 2));
    return;
  }

  if (cmd === "env") {
    const created = await createGrantRequest(gateUrl, flags);
    console.error(`[hy-agent-gate] Approve [${created.checkCode}]: ${created.approvalUrl}`);
    const approved = await pollUntilResolved(gateUrl, created.grantId, Number(flags.timeout || 600));
    for (const [k, v] of Object.entries(approved.env || {})) {
      console.log(`export ${k}=${shellEscape(v)}`);
    }
    return;
  }

  if (cmd === "run") {
    if (passThrough.length === 0) {
      throw new Error("Provide a command after -- (e.g. hy-agent-gate run --providers openai -- claude)");
    }
    const created = await createGrantRequest(gateUrl, flags);
    console.error(`[hy-agent-gate] Requesting access (${created.riskLevel} risk)`);
    console.error(`[hy-agent-gate] Check code : ${created.checkCode}`);
    console.error(`[hy-agent-gate] Approve at : ${created.approvalUrl}`);
    const approved = await pollUntilResolved(gateUrl, created.grantId, Number(flags.timeout || 600));
    console.error(`[hy-agent-gate] Approved! Launching command with ephemeral proxy credentials...`);

    const child = spawn(passThrough[0], passThrough.slice(1), {
      stdio: "inherit",
      env: { ...process.env, ...(approved.env || {}) },
    });

    const exitCode = await new Promise((resolve) => {
      child.on("close", (code) => resolve(code ?? 1));
    });

    if (!flags.keep) {
      await revokeGrant(gateUrl, created.grantId, approved.token);
      console.error(`[hy-agent-gate] Auto-revoked grant ${created.grantId}.`);
    }
    process.exit(exitCode);
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`[hy-agent-gate] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
