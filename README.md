# hy-agent-gate

**Self-hosted zero-trust secret proxy & WebAuthn Passkey approval gateway for cloud coding agents.**

> Your cloud coding agents (Claude Projects, Codex Cloud, Cursor Cloud, Gemini CLI, OpenHands, Docker / E2B / Daytona sandboxes) ask for short-lived, budget-capped tokens. You approve on your desktop with **Mac Touch ID / Windows Hello / 1Password Passkey**. **Real API keys never enter any sandbox.**

[English](./README.md) · [简体中文](./README.zh-CN.md) · **[Interactive Online Playground (No Docker Required) →](https://coderwhy.github.io/hy-agent-gate/)**

> **Try it in 30 seconds in your browser:** Open the **[Live Interactive Playground](https://coderwhy.github.io/hy-agent-gate/)** to experience the full flow — Cloud Agent requests a Grant → Feishu / WeCom / DingTalk / Slack approval card → Real browser Touch ID / Passkey intent signing → Live proxy pipeline & `HTTP 402` budget circuit breaker — with zero server setup!

![Why hy-agent-gate: Traditional Plaintext Keys vs Zero-Trust Gateway](./docs/assets/diagram_1_pain_vs_solution.png)

---

## Why hy-agent-gate?

When you move software development into cloud coding environments, putting long-lived API keys in `.env` or sandbox secrets means a single prompt injection, malicious dependency, or shared log leaks your keys forever.

`hy-agent-gate` deploys in **one single server with `docker compose up -d`** (PostgreSQL + Node 22 + Caddy auto-HTTPS), keeping 100% of secrets, approvals, and audit trails inside your own VPC or private network:

- **Zero real keys in sandboxes**: Agents receive Ed25519-signed short-lived Grant Tokens (`ag_...`) and point SDKs (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, etc.) at `hy-agent-gate`. Real keys stay AES-256-GCM encrypted in your database and are swapped in only inside the proxy layer.
- **Desktop Touch ID / Passkey exact-intent approval**: Every grant computes a canonical SHA-256 hash of `{ agent, environment, providers, scopes, reason, ttl, maxUsd }` and binds it into the WebAuthn challenge. No native iOS app required—works directly in your desktop browser with live SSE + desktop notifications.
- **Built for both Mode A & Mode B from day one**:
  - **Mode A (First-party cloud environments)**: Claude Projects, Codex Cloud, Cursor Cloud, Gemini CLI connect via built-in Streamable HTTP **MCP (`/mcp`)** or one-line `curl /bootstrap.sh | sh`.
  - **Mode B (Self-hosted sandboxes)**: Wrap Docker / Daytona / E2B / Fly.io runs with `hy-agent-gate run --providers ... -- <cmd>` (auto-revokes token on exit).
  - **Mode C (CI/CD OIDC)**: GitHub Actions / GitLab CI exchange OIDC JWTs at `/v1/ci/token` for Passkey-approved short-lived deploy tokens—zero stored CI deploy secrets.
- **Enterprise & China network friendly**: Built-in support for global + domestic China LLM providers (`OpenAI`, `Anthropic`, `Gemini`, `DeepSeek`, `Alibaba DashScope/Qwen`, `Volcengine Ark`, `Moonshot/Kimi`, `Zhipu GLM`, `OpenRouter`, `Cloudflare`, `GitHub`, plus arbitrary custom HTTP APIs) with smart `UPSTREAM_HTTPS_PROXY` routing (domestic APIs go direct automatically).
- **Enterprise IM approval cards (Feishu / WeCom / DingTalk / Slack)**: Push rich risk-colored approval cards and `402` budget cutoff alerts directly to your team chat with HMAC-SHA256 signing and risk-level routing (see [docs/notifications-im.md](./docs/notifications-im.md)). One click jumps directly to desktop Touch ID / Passkey signing.
- **Hard FinOps budget caps & Fail-Closed revocation**: Real-time SSE streaming pass-through with token/USD accounting (`402` cutoff on cap), 1-click grant or entire-environment kill, and **Fail-Closed (`503`)** if revocation storage becomes stale.
- **Open-standard aligned**: Exports `/.well-known/jwks.json` (EdDSA) and structures JWT claims cleanly alongside OAuth `jwt-bearer` / IETF Workload Authorization Grant (WAG) patterns.

---

## Architecture

![hy-agent-gate End-to-End Zero-Trust Approval & Proxy Workflow](./docs/assets/diagram_2_approval_flow.png)

![Solo Developer to Enterprise Team Deployment & Risk Routing](./docs/assets/diagram_3_enterprise_rollout.png)

---

## Quick Start (Single-Server Docker Compose)

```bash
git clone https://github.com/coderwhy/hy-agent-gate.git
cd hy-agent-gate
cp .env.example .env
# Edit .env: set GATE_DOMAIN, PUBLIC_URL, POSTGRES_PASSWORD, MASTER_KEY, ADMIN_BOOTSTRAP_TOKEN
docker compose up -d
```

1. Open `https://<GATE_DOMAIN>` in your desktop browser.
2. Sign in once with `ADMIN_BOOTSTRAP_TOKEN`, click **Register Touch ID / Passkey**, then add your encrypted upstream keys in **Secrets Vault**.
3. Optionally set `ALLOW_ADMIN_TOKEN_APPROVAL=false` in `.env` and restart for strict Passkey-only approvals.

## Local Development & Tests

```bash
pnpm install
pnpm build
pnpm test
pnpm dev
```

Visit `http://localhost:8787` (WebAuthn works natively on `localhost` without HTTPS!).

---

## Connecting Agents

### Mode A — Claude Code / Claude Projects / Codex / Cursor (Remote MCP)
```bash
claude mcp add --transport http hy-agent-gate https://gate.yourcompany.com/mcp
```

### Mode B — Any Cloud Sandbox (Docker / Daytona / E2B / Fly.io)
```bash
curl -fsSL https://gate.yourcompany.com/bootstrap.sh | sh
hy-agent-gate run \
  --gate https://gate.yourcompany.com \
  --mode sandbox \
  --providers openai,deepseek \
  --max-usd 5 \
  --reason "Implement issue #42 and run unit tests" \
  -- claude -p "Fix failing tests"
```

### Mode C — GitHub Actions OIDC Zero-Stored-Secret Deploy
See [docs/integrating-agents.md](./docs/integrating-agents.md) and [docs/deployment-enterprise.md](./docs/deployment-enterprise.md).

## License

MIT
