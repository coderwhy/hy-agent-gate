# Integrating Cloud Coding Agents & CI/CD

`hy-agent-gate` supports both **Mode A** (first-party managed cloud environments) and **Mode B** (self-hosted/controlled sandboxes), plus **Mode C** (CI/CD OIDC).

## Mode A: First-Party Cloud Environments (Claude Projects / Codex Cloud / Cursor / Gemini CLI)

### Option A1 — Streamable HTTP MCP (Recommended, zero install)
Register `https://gate.yourcompany.com/mcp` in your agent host:
- **Claude Code**: `claude mcp add --transport http hy-agent-gate https://gate.yourcompany.com/mcp`
- **Codex / Cursor**: Add remote MCP URL `https://gate.yourcompany.com/mcp`
- **Stdio-only MCP hosts**: Run `hy-agent-gate mcp --gate https://gate.yourcompany.com`

### Option A2 — Cloud Workspace Startup Script
Add this to your repository's cloud setup script (e.g. Claude Projects / Codex Cloud setup command):
```sh
curl -fsSL https://gate.yourcompany.com/bootstrap.sh | sh
```
Then inside the session, ask your agent (using `packages/cli/skills/SKILL.md`) to request a grant:
```sh
eval "$(hy-agent-gate env --gate https://gate.yourcompany.com --mode cloud-first-party --providers openai,deepseek --max-usd 5 --reason 'Implement billing API')"
```

## Mode B: Self-Hosted Sandboxes (Docker / Daytona / E2B / Fly.io)

Use `hy-agent-gate run` to inject ephemeral proxy variables strictly into the child process and **auto-revoke the grant immediately on process exit**:

```sh
hy-agent-gate run \
  --gate https://gate.yourcompany.com \
  --mode sandbox \
  --env-id "daytona-pr-128" \
  --providers anthropic,deepseek \
  --max-usd 8 \
  --ttl 7200 \
  --reason "Fix failing checkout integration tests" \
  -- claude -p "Run pnpm test, fix failures, and summarize changes"
```

## Mode C: GitHub Actions Zero-Stored-Secret OIDC Deploy

1. In the Desktop Web Console → **CI / OIDC**, create a policy matching `my-org/my-repo` on `refs/heads/main` with provider `cloudflare` and scope `cloudflare:workers:deploy`.
2. In `.github/workflows/deploy.yml` (note: **zero** deploy secrets stored in GitHub!):

```yaml
permissions:
  id-token: write
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Acquire Passkey-approved short-lived deploy token
        run: |
          OIDC_JWT=$(curl -fsSL -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
            "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://gate.yourcompany.com" | jq -r .value)
          curl -fsSL https://gate.yourcompany.com/bootstrap.sh | sh
          eval "$(hy-agent-gate ci-token --gate https://gate.yourcompany.com --oidc-jwt "$OIDC_JWT" --providers cloudflare --scopes cloudflare:workers:deploy)"
          npx wrangler deploy
```
