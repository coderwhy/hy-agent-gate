---
name: hy-agent-gate
description: Request short-lived, Passkey-approved API tokens from your self-hosted hy-agent-gate gateway instead of ever asking the user for raw API keys.
---

# hy-agent-gate Skill

Never ask the human user to paste long-lived API keys into chat or commit `.env` secrets into a cloud sandbox.

## When you need a model API or cloud deploy credential

1. **If connected via MCP (`<GATE_URL>/mcp`)**:
   - Call `gate_list_providers` to see configured providers.
   - Call `gate_request_grant` with the minimal `providers`, `scopes`, `maxUsd`, `ttlSeconds`, and a crisp `reason`.
   - Show the user the returned `approvalUrl` and `checkCode` in one line and wait for them to approve via desktop Touch ID / Passkey.
   - Call `gate_check_grant` to obtain the short-lived `token` and SDK `env` variables (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`, etc.).
   - When your task completes, call `gate_revoke_grant` to clean up early.

2. **If running inside a shell / cloud sandbox (Claude Projects, Codex Cloud, Docker, Daytona, E2B)**:
   ```bash
   curl -fsSL "$HY_AGENT_GATE_URL/bootstrap.sh" | sh
   eval "$(hy-agent-gate env --gate "$HY_AGENT_GATE_URL" --providers openai,deepseek --max-usd 5 --reason 'Describe task')"
   ```
   Or wrap a single command so credentials live only in memory and auto-revoke on exit:
   ```bash
   hy-agent-gate run --gate "$HY_AGENT_GATE_URL" --providers openai --max-usd 5 --reason 'Run test suite' -- pnpm test
   ```
