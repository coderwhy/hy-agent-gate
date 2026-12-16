# Enterprise Deployment Guide (Single-Server Docker Compose)

## 1. Public Domain Deployment (Automatic Let's Encrypt HTTPS)

1. Point an `A` DNS record (e.g. `gate.company.com`) to your cloud server's public IP (ports `80` and `443` open).
2. Generate strong secrets:
   ```bash
   cp .env.example .env
   openssl rand -hex 32   # use for MASTER_KEY
   openssl rand -hex 24   # use for POSTGRES_PASSWORD and ADMIN_BOOTSTRAP_TOKEN
   ```
3. Start the full stack:
   ```bash
   docker compose up -d
   docker compose logs -f hy-agent-gate
   ```
4. Visit `https://gate.company.com`, sign in with `ADMIN_BOOTSTRAP_TOKEN`, register your team's Passkeys (Touch ID / Windows Hello / YubiKey / 1Password), and set `ALLOW_ADMIN_TOKEN_APPROVAL=false` in `.env` for strict Passkey-only approvals.

## 2. Corporate Intranet / Air-Gapped Deployment

WebAuthn (Passkey / Touch ID) requires a Secure Context (HTTPS) on any hostname other than `localhost`.
For private VPC / intranet domains (e.g. `gate.internal.corp`):

1. Uncomment `tls internal` inside `Caddyfile` (or mount your enterprise internal CA certificate & key).
2. Trust Caddy's root CA (or your enterprise CA) on developer laptops.
3. Access `https://gate.internal.corp` — Touch ID and Passkeys work identically offline inside your intranet.

## 3. China Network / Split-Routing Upstream Proxy

Set `UPSTREAM_HTTPS_PROXY=http://proxy.internal:7890` in `.env`.
By default, `NO_PROXY_PROVIDERS=deepseek,dashscope,ark,moonshot,zhipu` routes domestic China providers **direct**, while routing `openai`, `anthropic`, `gemini`, and `openrouter` through your compliant outbound proxy.

## 4. Backup & Disaster Recovery

- **PostgreSQL volume (`pg_data`)**: holds grants, audit logs, Passkeys, OIDC policies, and AES-256-GCM encrypted secrets.
- **`MASTER_KEY` & `gate_data/issuer-ed25519.pem`**: back up `MASTER_KEY` in your enterprise password vault; rotating `issuer-ed25519.pem` immediately invalidates all previously issued tokens.
