import { startAuthentication, startRegistration } from "@simplewebauthn/browser";

interface AuthStatus {
  authenticated: boolean;
  owner: string | null;
  method: string | null;
  passkeyCount: number;
  allowAdminTokenApproval: boolean;
  rpId: string;
  origin: string;
  publicUrl: string;
}

interface Grant {
  grantId: string;
  checkCode: string;
  agentName: string;
  environmentId: string;
  mode: string;
  providers: string[];
  scopes: string[];
  reason: string;
  ttlSeconds: number;
  maxUsd: number;
  status: string;
  riskLevel: "low" | "medium" | "high";
  riskReasons: string[];
  requestHash: string;
  createdAt: string;
  expiresAt: string | null;
  approvedBy: string | null;
  approvalMethod: string | null;
  spentUsd: number;
  requestCount: number;
}

interface SecretSummary {
  id: string;
  providerId: string;
  label: string;
  baseUrlOverride: string | null;
  maskedValue: string;
  enabled: boolean;
  updatedAt: string;
}

interface BuiltinProvider {
  id: string;
  name: string;
  category: string;
  defaultBaseUrl: string;
  domestic?: boolean;
}

interface PasskeySummary {
  id: string;
  deviceName: string;
  ownerName: string;
  createdAt: string;
  lastUsedAt: string | null;
}

interface OidcPolicy {
  id: string;
  name: string;
  issuer: string;
  repositoryPattern: string;
  refPattern: string;
  allowedProviders: string[];
  allowedScopes: string[];
  maxTtlSeconds: number;
  maxUsd: number;
  requireHumanApproval: boolean;
}

interface AuditLog {
  id: string;
  timestamp: string;
  eventType: string;
  actor: string;
  grantId: string | null;
  providerId: string | null;
  statusCode: number | null;
  costUsd: number | null;
  inputTokens: number | null;
  outputTokens: number | null;
}

interface NotificationChannel {
  id: string;
  name: string;
  provider: "feishu" | "wecom" | "dingtalk" | "slack" | "webhook";
  maskedWebhookUrl: string;
  hasSecret: boolean;
  events: string[];
  minRiskLevel: "low" | "medium" | "high";
  enabled: boolean;
  updatedAt: string;
}

type TabId = "grants" | "secrets" | "notifications" | "oidc" | "passkeys" | "audit" | "connect";

const state = {
  auth: null as AuthStatus | null,
  tab: "grants" as TabId,
  grants: [] as Grant[],
  secrets: [] as SecretSummary[],
  builtinProviders: [] as BuiltinProvider[],
  notifications: [] as NotificationChannel[],
  passkeys: [] as PasskeySummary[],
  oidcPolicies: [] as OidcPolicy[],
  auditLogs: [] as AuditLog[],
  stats: { totalSpentUsd: 0, activeGrants: 0, pendingGrants: 0, totalGrants: 0 },
  sseConnected: false,
  toast: null as string | null,
  highlightGrantId: new URLSearchParams(window.location.search).get("approve"),
};

let sse: EventSource | null = null;
let toastTimer: number | null = null;

function esc(s: unknown): string {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function showToast(msg: string) {
  state.toast = msg;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = null;
    render();
  }, 4200);
  render();
}

async function api<T = unknown>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string; message?: string }).message || (data as { error?: string }).error || `HTTP ${res.status}`);
  }
  return data as T;
}

async function loadAll() {
  state.auth = await api<AuthStatus>("/v1/admin/auth/status");
  if (!state.auth.authenticated) {
    render();
    return;
  }
  const [gRes, sRes, nRes, pRes, oRes, aRes] = await Promise.all([
    api<{ grants: Grant[] }>("/v1/grants"),
    api<{ secrets: SecretSummary[]; builtinProviders: BuiltinProvider[] }>("/v1/admin/secrets"),
    api<{ channels: NotificationChannel[] }>("/v1/admin/notifications"),
    api<{ passkeys: PasskeySummary[] }>("/v1/admin/passkeys"),
    api<{ policies: OidcPolicy[] }>("/v1/ci/policies"),
    api<{ logs: AuditLog[]; stats: typeof state.stats }>("/v1/admin/audit?limit=100"),
  ]);
  state.grants = gRes.grants;
  state.secrets = sRes.secrets;
  state.builtinProviders = sRes.builtinProviders;
  state.notifications = nRes.channels;
  state.passkeys = pRes.passkeys;
  state.oidcPolicies = oRes.policies;
  state.auditLogs = aRes.logs;
  state.stats = aRes.stats;
  connectSse();
  render();
}

function connectSse() {
  if (sse) return;
  sse = new EventSource("/v1/admin/events", { withCredentials: true });
  sse.addEventListener("connected", () => {
    state.sseConnected = true;
    render();
  });
  sse.addEventListener("grant.created", (ev) => {
    const payload = JSON.parse((ev as MessageEvent).data) as {
      data: { agentName: string; providers: string[]; reason: string; checkCode: string; grantId: string };
    };
    showToast(`New request from ${payload.data.agentName} (${payload.data.checkCode}): ${payload.data.providers.join(", ")}`);
    if ("Notification" in window && Notification.permission === "granted") {
      const n = new Notification(`hy-agent-gate: ${payload.data.agentName} asks for access`, {
        body: `[${payload.data.checkCode}] ${payload.data.providers.join(", ")} — ${payload.data.reason}`,
      });
      n.onclick = () => {
        window.focus();
        state.highlightGrantId = payload.data.grantId;
        state.tab = "grants";
        render();
      };
    }
    void loadAll();
  });
  for (const evType of ["grant.approved", "grant.rejected", "grant.revoked", "env.revoked", "proxy.budget_exceeded"]) {
    sse.addEventListener(evType, () => void loadAll());
  }
  sse.onerror = () => {
    state.sseConnected = false;
    render();
  };
}

async function handlePasskeyLogin() {
  try {
    const { challengeId, options } = await api<{ challengeId: string; options: Parameters<typeof startAuthentication>[0]["optionsJSON"] }>(
      "/v1/admin/auth/webauthn/login/options",
      { method: "POST" },
    );
    const assertion = await startAuthentication({ optionsJSON: options });
    await api("/v1/admin/auth/webauthn/login/verify", {
      method: "POST",
      body: JSON.stringify({ challengeId, response: assertion }),
    });
    showToast("Signed in with Passkey");
    await loadAll();
  } catch (err) {
    showToast(`Passkey sign-in failed: ${(err as Error).message}`);
  }
}

async function handleRegisterPasskey() {
  try {
    const ownerName = window.prompt("Owner name (e.g. Alex):", state.auth?.owner || "Owner") || "Owner";
    const deviceName = window.prompt("Device label (e.g. MacBook Pro Touch ID):", "Mac Touch ID") || "Desktop Passkey";
    const { challengeId, options } = await api<{
      challengeId: string;
      options: Parameters<typeof startRegistration>[0]["optionsJSON"];
    }>("/v1/admin/passkeys/register/options", {
      method: "POST",
      body: JSON.stringify({ ownerName, deviceName }),
    });
    const attestation = await startRegistration({ optionsJSON: options });
    await api("/v1/admin/passkeys/register/verify", {
      method: "POST",
      body: JSON.stringify({ challengeId, response: attestation }),
    });
    showToast(`Registered Passkey: ${deviceName}`);
    await loadAll();
  } catch (err) {
    showToast(`Passkey registration failed: ${(err as Error).message}`);
  }
}

async function approveWithPasskey(grantId: string) {
  try {
    const { challengeId, options } = await api<{
      challengeId: string;
      options: Parameters<typeof startAuthentication>[0]["optionsJSON"];
    }>(`/v1/grants/${grantId}/approve/webauthn/options`, { method: "POST" });
    const assertion = await startAuthentication({ optionsJSON: options });
    await api(`/v1/grants/${grantId}/approve/webauthn/verify`, {
      method: "POST",
      body: JSON.stringify({ challengeId, response: assertion }),
    });
    showToast("Approved with Touch ID / Passkey signature");
    await loadAll();
  } catch (err) {
    showToast(`Passkey approval failed: ${(err as Error).message}`);
  }
}

async function approveWithSession(grantId: string) {
  try {
    await api(`/v1/grants/${grantId}/approve`, { method: "POST", body: JSON.stringify({}) });
    showToast("Grant approved");
    await loadAll();
  } catch (err) {
    showToast(`Approval failed: ${(err as Error).message}`);
  }
}

async function rejectGrant(grantId: string) {
  await api(`/v1/grants/${grantId}/reject`, { method: "POST", body: JSON.stringify({ reason: "Rejected in console" }) });
  showToast("Grant rejected");
  await loadAll();
}

async function revokeGrant(grantId: string) {
  await api(`/v1/grants/${grantId}/revoke`, { method: "POST", body: JSON.stringify({ reason: "Revoked in console" }) });
  showToast("Grant revoked immediately");
  await loadAll();
}

async function revokeEnv(envId: string) {
  if (!window.confirm(`Revoke ALL grants for environment "${envId}" immediately?`)) return;
  await api(`/v1/grants/environments/${encodeURIComponent(envId)}/revoke`, {
    method: "POST",
    body: JSON.stringify({ reason: "Environment killed in console" }),
  });
  showToast(`Revoked all grants for ${envId}`);
  await loadAll();
}

function renderAuthScreen(): string {
  const hasPasskey = (state.auth?.passkeyCount ?? 0) > 0;
  return `
    <div class="auth-wrap">
      <div class="auth-box">
        <div class="brand" style="margin-bottom:20px;">
          <div class="brand-badge">HY</div>
          <div>
            <h1>hy-agent-gate</h1>
            <p>Zero-Trust Secret Proxy &amp; Passkey Approval Console</p>
          </div>
        </div>
        ${
          hasPasskey
            ? `<button id="btn-pk-login" class="btn primary" style="width:100%;padding:12px;margin-bottom:16px;">
                 Sign in with Touch ID / Passkey
               </button>`
            : `<p style="font-size:13px;color:var(--muted);margin-bottom:14px;">
                 First-time setup: enter your <code>ADMIN_BOOTSTRAP_TOKEN</code> from server logs, then register your Mac Touch ID / Windows Hello Passkey.
               </p>`
        }
        <form id="form-token-login" style="display:flex;flex-direction:column;gap:10px;">
          <label class="field">
            <span>Admin Bootstrap Token</span>
            <input id="input-bootstrap" type="password" placeholder="ag_admin_..." autocomplete="off" required />
          </label>
          <button type="submit" class="btn ${hasPasskey ? "" : "accent"}" style="width:100%;">
            Sign in with Bootstrap Token
          </button>
        </form>
      </div>
    </div>
  `;
}

function renderGrantsTab(): string {
  const pending = state.grants
    .filter((g) => g.status === "pending")
    .sort((a, b) => (a.grantId === state.highlightGrantId ? -1 : b.grantId === state.highlightGrantId ? 1 : 0));
  const others = state.grants.filter((g) => g.status !== "pending");
  const hasPasskey = (state.auth?.passkeyCount ?? 0) > 0;

  const pendingHtml =
    pending.length === 0
      ? `<div class="card empty">No pending approval requests. Cloud agents requesting access via CLI or MCP will appear here in real time.</div>`
      : pending
          .map((g) => {
            const hl = state.highlightGrantId === g.grantId ? "highlight" : "";
            return `
              <div class="card ${hl}">
                <div class="card-head">
                  <div>
                    <span class="risk ${g.riskLevel}">${g.riskLevel} risk</span>
                    <strong style="margin-left:8px;font-size:16px;">${esc(g.agentName)}</strong>
                    <span class="status-badge" style="margin-left:6px;">${esc(g.mode)}</span>
                  </div>
                  <div class="mono" style="font-size:14px;color:var(--accent);font-weight:700;">
                    Code: ${esc(g.checkCode)}
                  </div>
                </div>
                <div class="reason-box">${esc(g.reason)}</div>
                <div class="chips">
                  ${g.providers.map((p) => `<span class="chip">provider:${esc(p)}</span>`).join("")}
                  ${g.scopes
                    .map((s) => {
                      const isW = /:(write|deploy|admin|delete)$/i.test(s) || s === "*";
                      return `<span class="chip ${isW ? "write" : ""}">${esc(s)}</span>`;
                    })
                    .join("")}
                </div>
                <div class="meta-row">
                  <span>env: ${esc(g.environmentId)}</span>
                  <span>ttl: ${Math.round(g.ttlSeconds / 60)} min</span>
                  <span>cap: $${g.maxUsd.toFixed(2)}</span>
                  <span>sha256: ${esc(g.requestHash.slice(0, 16))}…</span>
                </div>
                <div style="font-size:12px;color:var(--muted);">
                  Risk notes: ${g.riskReasons.map(esc).join(" · ")}
                </div>
                <div class="btn-row">
                  ${
                    hasPasskey
                      ? `<button class="btn primary" data-approve-pk="${esc(g.grantId)}">Approve with Touch ID / Passkey</button>`
                      : ""
                  }
                  ${
                    state.auth?.allowAdminTokenApproval || !hasPasskey
                      ? `<button class="btn ${hasPasskey ? "" : "primary"}" data-approve-session="${esc(g.grantId)}">Approve (Admin Session)</button>`
                      : ""
                  }
                  <button class="btn danger" data-reject="${esc(g.grantId)}">Reject</button>
                </div>
              </div>
            `;
          })
          .join("");

  const historyHtml =
    others.length === 0
      ? `<div class="empty">No historical grants yet.</div>`
      : `<table>
          <thead>
            <tr>
              <th>Agent / Env</th>
              <th>Providers &amp; Scopes</th>
              <th>Status</th>
              <th>Spend / Cap</th>
              <th>Expires</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${others
              .map(
                (g) => `
              <tr>
                <td>
                  <strong>${esc(g.agentName)}</strong>
                  <div class="mono" style="font-size:11px;color:var(--muted);">${esc(g.environmentId)}</div>
                </td>
                <td>
                  <div class="mono" style="font-size:12px;">${esc(g.providers.join(", "))}</div>
                  <div class="mono" style="font-size:11px;color:var(--muted);">${esc(g.scopes.join(", "))}</div>
                </td>
                <td><span class="status-badge ${esc(g.status)}">${esc(g.status)}</span></td>
                <td class="mono">$${g.spentUsd.toFixed(4)} / $${g.maxUsd.toFixed(2)} <span style="color:var(--muted);">(${g.requestCount} req)</span></td>
                <td class="mono" style="font-size:11px;">${g.expiresAt ? esc(new Date(g.expiresAt).toLocaleString()) : "—"}</td>
                <td>
                  ${
                    g.status === "approved"
                      ? `<button class="btn danger sm" data-revoke="${esc(g.grantId)}">Revoke</button>
                         <button class="btn sm" data-revoke-env="${esc(g.environmentId)}">Kill Env</button>`
                      : "—"
                  }
                </td>
              </tr>
            `,
              )
              .join("")}
          </tbody>
        </table>`;

  return `
    <h2 style="font-size:15px;margin:0 0 12px;">Pending Approvals (${pending.length})</h2>
    ${pendingHtml}
    <h2 style="font-size:15px;margin:24px 0 12px;">Active &amp; Recent Grants</h2>
    <div class="card" style="overflow-x:auto;">${historyHtml}</div>
  `;
}

function renderSecretsTab(): string {
  const providerOpts = state.builtinProviders
    .map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.id)})${p.domestic ? " · CN Direct" : ""}</option>`)
    .join("");
  return `
    <div class="card">
      <h2 style="font-size:15px;margin:0 0 12px;">Add or Rotate Encrypted Upstream Secret</h2>
      <p style="font-size:12px;color:var(--muted);margin:0 0 14px;">
        Encrypted at rest with AES-256-GCM. Real keys are injected only inside the server proxy layer and are never exposed to cloud agents or returned by any API.
      </p>
      <form id="form-secret">
        <div class="form-grid">
          <label class="field">
            <span>Provider</span>
            <select id="sec-provider">${providerOpts}<option value="custom">Custom Provider...</option></select>
          </label>
          <label class="field">
            <span>Custom Provider ID (optional)</span>
            <input id="sec-custom-id" placeholder="e.g. internal-llm" />
          </label>
          <label class="field">
            <span>API Key / Token (write-only)</span>
            <input id="sec-raw" type="password" placeholder="sk-..." required />
          </label>
          <label class="field">
            <span>Base URL Override (optional)</span>
            <input id="sec-baseurl" placeholder="Leave blank for built-in default" />
          </label>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn primary">Encrypt &amp; Save Secret</button>
        </div>
      </form>
    </div>
    <div class="card" style="overflow-x:auto;">
      <h2 style="font-size:15px;margin:0 0 12px;">Configured Providers (${state.secrets.length})</h2>
      ${
        state.secrets.length === 0
          ? `<div class="empty">No secrets stored yet. Add OpenAI, Anthropic, DeepSeek, Qwen, or Cloudflare above.</div>`
          : `<table>
              <thead><tr><th>Provider</th><th>Label</th><th>Masked Key</th><th>Proxy Endpoint</th><th>Action</th></tr></thead>
              <tbody>
                ${state.secrets
                  .map(
                    (s) => `
                  <tr>
                    <td class="mono"><strong>${esc(s.providerId)}</strong></td>
                    <td>${esc(s.label)}</td>
                    <td class="mono">${esc(s.maskedValue)}</td>
                    <td class="mono" style="font-size:11px;">${esc(state.auth?.publicUrl)}/proxy/${esc(s.providerId)}</td>
                    <td><button class="btn danger sm" data-del-secret="${esc(s.providerId)}">Delete</button></td>
                  </tr>
                `,
                  )
                  .join("")}
              </tbody>
            </table>`
      }
    </div>
  `;
}

function renderNotificationsTab(): string {
  const providerLabels: Record<NotificationChannel["provider"], string> = {
    feishu: "飞书 / Lark",
    wecom: "企业微信 (WeCom)",
    dingtalk: "钉钉 (DingTalk)",
    slack: "Slack",
    webhook: "Generic Webhook",
  };

  return `
    <div class="card">
      <h2 style="font-size:15px;margin:0 0 8px;">Add IM Approval Card Channel (飞书 / 企业微信 / 钉钉 / Slack)</h2>
      <p style="font-size:12px;color:var(--muted);margin:0 0 14px;">
        Push rich approval cards directly into your team chat with a 1-click deep link straight to desktop Touch ID / Passkey signing.
        Webhook URLs &amp; HMAC signing secrets are stored AES-256-GCM encrypted. Domestic CN bots connect directly without overseas proxy.
      </p>
      <form id="form-notify">
        <div class="form-grid">
          <label class="field">
            <span>Platform</span>
            <select id="ntf-provider">
              <option value="feishu">飞书 / Lark (Interactive Card + HMAC Sign)</option>
              <option value="wecom">企业微信 WeCom (Template Card)</option>
              <option value="dingtalk">钉钉 DingTalk (ActionCard + HMAC Sign)</option>
              <option value="slack">Slack (Block Kit Card)</option>
              <option value="webhook">Custom Enterprise Webhook (Signed JSON)</option>
            </select>
          </label>
          <label class="field">
            <span>Channel Name</span>
            <input id="ntf-name" placeholder="e.g. 研发审批群 / SRE 生产发布群" required />
          </label>
          <label class="field">
            <span>Webhook URL (write-only, encrypted)</span>
            <input id="ntf-url" type="url" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..." required />
          </label>
          <label class="field">
            <span>Signing Secret (optional, for Feishu / DingTalk / Webhook)</span>
            <input id="ntf-secret" type="password" placeholder="SEC... or Feishu sign secret" />
          </label>
          <label class="field">
            <span>Minimum Risk Level</span>
            <select id="ntf-risk">
              <option value="low">All requests (Low + Medium + High)</option>
              <option value="medium">Medium &amp; High risk only</option>
              <option value="high">High risk &amp; CI Prod Deploys only</option>
            </select>
          </label>
        </div>
        <div style="margin-top:12px;font-size:12px;color:var(--muted);display:flex;gap:14px;flex-wrap:wrap;">
          <label><input type="checkbox" name="ntf-ev" value="grant.created" checked /> New Approval Requests</label>
          <label><input type="checkbox" name="ntf-ev" value="grant.approved" checked /> Approved Receipts</label>
          <label><input type="checkbox" name="ntf-ev" value="grant.rejected" checked /> Rejected Receipts</label>
          <label><input type="checkbox" name="ntf-ev" value="grant.revoked" checked /> Revocations</label>
          <label><input type="checkbox" name="ntf-ev" value="env.revoked" checked /> Env Kills</label>
          <label><input type="checkbox" name="ntf-ev" value="proxy.budget_exceeded" checked /> Budget Cutoff (402)</label>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn primary">Encrypt &amp; Save IM Channel</button>
        </div>
      </form>
    </div>

    <div class="card" style="overflow-x:auto;">
      <h2 style="font-size:15px;margin:0 0 12px;">Configured IM Channels (${state.notifications.length})</h2>
      ${
        state.notifications.length === 0
          ? `<div class="empty">No IM channels configured yet. Add Feishu, WeCom, DingTalk, or Slack above to receive interactive approval cards.</div>`
          : `<table>
              <thead>
                <tr><th>Name</th><th>Platform</th><th>Masked Webhook</th><th>Risk Filter</th><th>Signing</th><th>Actions</th></tr>
              </thead>
              <tbody>
                ${state.notifications
                  .map(
                    (c) => `
                  <tr>
                    <td><strong>${esc(c.name)}</strong></td>
                    <td><span class="chip">${esc(providerLabels[c.provider])}</span></td>
                    <td class="mono" style="font-size:11px;">${esc(c.maskedWebhookUrl)}</td>
                    <td><span class="risk ${c.minRiskLevel}">${esc(c.minRiskLevel)}+</span></td>
                    <td class="mono" style="font-size:12px;">${c.hasSecret ? "HMAC-SHA256" : "None"}</td>
                    <td>
                      <button class="btn accent sm" data-test-ntf="${esc(c.id)}">Send Test Card</button>
                      <button class="btn danger sm" data-del-ntf="${esc(c.id)}">Delete</button>
                    </td>
                  </tr>
                `,
                  )
                  .join("")}
              </tbody>
            </table>`
      }
    </div>
  `;
}

function renderOidcTab(): string {
  return `
    <div class="card">
      <h2 style="font-size:15px;margin:0 0 12px;">Add CI/CD OIDC Policy (Zero-Stored-Secret Deploy)</h2>
      <p style="font-size:12px;color:var(--muted);margin:0 0 14px;">
        GitHub Actions or GitLab CI proves its identity via OIDC JWT (no permanent deploy secret in CI), waits for your desktop Touch ID approval, and receives a short-lived deploy token.
      </p>
      <form id="form-oidc">
        <div class="form-grid">
          <label class="field"><span>Policy Name</span><input id="oidc-name" placeholder="Prod Workers Deploy" required /></label>
          <label class="field"><span>Repository Glob</span><input id="oidc-repo" placeholder="my-org/*" required /></label>
          <label class="field"><span>Ref Glob</span><input id="oidc-ref" value="refs/heads/main" required /></label>
          <label class="field"><span>Allowed Providers (comma)</span><input id="oidc-providers" value="cloudflare" required /></label>
          <label class="field"><span>Allowed Scopes (comma)</span><input id="oidc-scopes" value="cloudflare:workers:deploy" required /></label>
          <label class="field"><span>Max TTL (seconds)</span><input id="oidc-ttl" type="number" value="1800" /></label>
        </div>
        <div class="btn-row">
          <button type="submit" class="btn primary">Save OIDC Policy</button>
        </div>
      </form>
    </div>
    <div class="card" style="overflow-x:auto;">
      <h2 style="font-size:15px;margin:0 0 12px;">Active CI/CD OIDC Policies (${state.oidcPolicies.length})</h2>
      ${
        state.oidcPolicies.length === 0
          ? `<div class="empty">No OIDC policies configured.</div>`
          : `<table>
              <thead><tr><th>Name</th><th>Repository / Ref</th><th>Providers &amp; Scopes</th><th>Human Approval</th><th>Action</th></tr></thead>
              <tbody>
                ${state.oidcPolicies
                  .map(
                    (p) => `
                  <tr>
                    <td><strong>${esc(p.name)}</strong></td>
                    <td class="mono">${esc(p.repositoryPattern)}<div style="font-size:11px;color:var(--muted);">${esc(p.refPattern)}</div></td>
                    <td class="mono" style="font-size:12px;">${esc(p.allowedProviders.join(", "))} · ${esc(p.allowedScopes.join(", "))}</td>
                    <td>${p.requireHumanApproval ? "Required (Passkey)" : "Auto"}</td>
                    <td><button class="btn danger sm" data-del-oidc="${esc(p.id)}">Delete</button></td>
                  </tr>
                `,
                  )
                  .join("")}
              </tbody>
            </table>`
      }
    </div>
  `;
}

function renderPasskeysTab(): string {
  return `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 style="font-size:15px;margin:0 0 6px;">Registered Passkeys (Touch ID / Windows Hello / 1Password)</h2>
          <p style="font-size:12px;color:var(--muted);margin:0;">
            RP ID: <code>${esc(state.auth?.rpId)}</code> · Origin: <code>${esc(state.auth?.origin)}</code>
          </p>
        </div>
        <button id="btn-reg-pk" class="btn primary">+ Register New Passkey</button>
      </div>
      <div style="margin-top:16px;">
        ${
          state.passkeys.length === 0
            ? `<div class="empty">No Passkeys registered yet. Register your Mac Touch ID or 1Password Passkey so approvals are cryptographically signed.</div>`
            : `<table>
                <thead><tr><th>Device</th><th>Owner</th><th>Created</th><th>Last Used</th><th>Action</th></tr></thead>
                <tbody>
                  ${state.passkeys
                    .map(
                      (p) => `
                    <tr>
                      <td><strong>${esc(p.deviceName)}</strong></td>
                      <td>${esc(p.ownerName)}</td>
                      <td class="mono" style="font-size:12px;">${esc(new Date(p.createdAt).toLocaleString())}</td>
                      <td class="mono" style="font-size:12px;">${p.lastUsedAt ? esc(new Date(p.lastUsedAt).toLocaleString()) : "Never"}</td>
                      <td><button class="btn danger sm" data-del-pk="${esc(p.id)}">Remove</button></td>
                    </tr>
                  `,
                    )
                    .join("")}
                </tbody>
              </table>`
        }
      </div>
    </div>
  `;
}

function renderAuditTab(): string {
  return `
    <div class="card" style="overflow-x:auto;">
      <h2 style="font-size:15px;margin:0 0 12px;">Recent Audit Trail (${state.auditLogs.length})</h2>
      <table>
        <thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>Provider</th><th>Status</th><th>Tokens / Cost</th></tr></thead>
        <tbody>
          ${state.auditLogs
            .map(
              (a) => `
            <tr>
              <td class="mono" style="font-size:11px;">${esc(new Date(a.timestamp).toLocaleTimeString())}</td>
              <td class="mono">${esc(a.eventType)}</td>
              <td class="mono" style="font-size:12px;">${esc(a.actor)}</td>
              <td class="mono">${esc(a.providerId || "—")}</td>
              <td class="mono">${a.statusCode ?? "—"}</td>
              <td class="mono" style="font-size:11px;">
                ${a.inputTokens !== null ? `${a.inputTokens}in/${a.outputTokens}out · ` : ""}
                ${a.costUsd !== null ? `$${a.costUsd.toFixed(5)}` : "—"}
              </td>
            </tr>
          `,
            )
            .join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderConnectTab(): string {
  const base = state.auth?.publicUrl || window.location.origin;
  return `
    <div class="card">
      <h2 style="font-size:15px;margin:0 0 8px;">Mode A: First-Party Cloud Agents (Claude Projects / Codex Cloud / Cursor / Gemini CLI)</h2>
      <p style="font-size:13px;color:var(--muted);">Connect directly via Streamable HTTP MCP (zero install), or add one line to your cloud workspace startup script:</p>
      <pre class="code"># Option 1 — Remote MCP Server (Claude Code / Codex / Cursor)
claude mcp add --transport http hy-agent-gate ${esc(base)}/mcp

# Option 2 — Cloud Startup Script (works in ANY Linux cloud container)
curl -fsSL ${esc(base)}/bootstrap.sh | sh
eval "$(hy-agent-gate env --gate ${esc(base)} --mode cloud-first-party --providers anthropic,openai,deepseek --max-usd 5 --reason 'Cloud coding session')"</pre>
    </div>

    <div class="card">
      <h2 style="font-size:15px;margin:0 0 8px;">Mode B: Self-Hosted Sandboxes (Docker / Daytona / E2B / Fly.io)</h2>
      <p style="font-size:13px;color:var(--muted);">Wrap your coding agent subprocess so short-lived tokens live only in memory and auto-revoke on exit:</p>
      <pre class="code">curl -fsSL ${esc(base)}/bootstrap.sh | sh
hy-agent-gate run \\
  --gate ${esc(base)} \\
  --mode sandbox \\
  --providers openai,deepseek \\
  --max-usd 5 \\
  --reason "Implement feature #42 in isolated sandbox" \\
  -- claude -p "Fix failing tests and open a PR"</pre>
    </div>

    <div class="card">
      <h2 style="font-size:15px;margin:0 0 8px;">Mode C: GitHub Actions Zero-Stored-Secret OIDC Deploy</h2>
      <pre class="code">permissions:
  id-token: write
  contents: read
steps:
  - name: Request deploy token from hy-agent-gate (waits for desktop Touch ID)
    run: |
      OIDC_JWT=$(curl -sS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \\
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=${esc(base)}" | jq -r .value)
      curl -fsSL ${esc(base)}/bootstrap.sh | sh
      eval "$(hy-agent-gate ci-token --gate ${esc(base)} --oidc-jwt "$OIDC_JWT" --providers cloudflare --scopes cloudflare:workers:deploy)"</pre>
    </div>
  `;
}

function render() {
  const root = document.getElementById("app")!;
  if (!state.auth) {
    root.innerHTML = `<div class="auth-wrap"><div style="color:var(--muted);">Loading hy-agent-gate...</div></div>`;
    return;
  }
  if (!state.auth.authenticated) {
    root.innerHTML = renderAuthScreen() + (state.toast ? `<div class="toast">${esc(state.toast)}</div>` : "");
    bindEvents();
    return;
  }

  const pendingCount = state.grants.filter((g) => g.status === "pending").length;
  const tabBody =
    state.tab === "grants"
      ? renderGrantsTab()
      : state.tab === "secrets"
        ? renderSecretsTab()
        : state.tab === "notifications"
          ? renderNotificationsTab()
          : state.tab === "oidc"
            ? renderOidcTab()
            : state.tab === "passkeys"
              ? renderPasskeysTab()
              : state.tab === "audit"
                ? renderAuditTab()
                : renderConnectTab();

  root.innerHTML = `
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <div class="brand-badge">HY</div>
          <div>
            <h1>hy-agent-gate</h1>
            <p>${esc(state.auth.publicUrl)} · Signed in as ${esc(state.auth.owner)}</p>
          </div>
        </div>
        <div class="top-actions">
          <span class="pill"><span class="dot" style="background:${state.sseConnected ? "var(--green)" : "var(--yellow)"};"></span>${state.sseConnected ? "Live SSE" : "Polling"}</span>
          ${
            state.auth.passkeyCount === 0
              ? `<button id="btn-top-reg-pk" class="btn primary sm">Register Touch ID / Passkey</button>`
              : ""
          }
          ${
            "Notification" in window && Notification.permission !== "granted"
              ? `<button id="btn-notify" class="btn sm">Enable Desktop Alerts</button>`
              : ""
          }
          <button id="btn-refresh" class="btn sm">Refresh</button>
          <button id="btn-logout" class="btn sm">Sign out</button>
        </div>
      </header>

      <section class="stats-grid">
        <div class="stat-card">
          <div class="label">Pending Approvals</div>
          <div class="value" style="color:${pendingCount > 0 ? "var(--yellow)" : "var(--text)"};">${pendingCount}</div>
        </div>
        <div class="stat-card">
          <div class="label">Active Grants</div>
          <div class="value" style="color:var(--green);">${state.stats.activeGrants}</div>
        </div>
        <div class="stat-card">
          <div class="label">Configured Providers</div>
          <div class="value">${state.secrets.length}</div>
        </div>
        <div class="stat-card">
          <div class="label">Total Tracked Spend</div>
          <div class="value">$${state.stats.totalSpentUsd.toFixed(4)}</div>
        </div>
      </section>

      <nav class="tabs">
        <button class="${state.tab === "grants" ? "active" : ""}" data-tab="grants">Approvals &amp; Grants${pendingCount > 0 ? ` (${pendingCount})` : ""}</button>
        <button class="${state.tab === "secrets" ? "active" : ""}" data-tab="secrets">Secrets Vault</button>
        <button class="${state.tab === "notifications" ? "active" : ""}" data-tab="notifications">IM Cards (${state.notifications.length})</button>
        <button class="${state.tab === "oidc" ? "active" : ""}" data-tab="oidc">CI / OIDC</button>
        <button class="${state.tab === "passkeys" ? "active" : ""}" data-tab="passkeys">Passkeys (${state.passkeys.length})</button>
        <button class="${state.tab === "audit" ? "active" : ""}" data-tab="audit">Audit Log</button>
        <button class="${state.tab === "connect" ? "active" : ""}" data-tab="connect">Connect Agents</button>
      </nav>

      <main>${tabBody}</main>
    </div>
    ${state.toast ? `<div class="toast">${esc(state.toast)}</div>` : ""}
  `;
  bindEvents();
}

function bindEvents() {
  document.getElementById("btn-pk-login")?.addEventListener("click", handlePasskeyLogin);
  document.getElementById("form-token-login")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const token = (document.getElementById("input-bootstrap") as HTMLInputElement).value.trim();
    try {
      await api("/v1/admin/auth/login/token", { method: "POST", body: JSON.stringify({ token }) });
      await loadAll();
    } catch (err) {
      showToast(`Login failed: ${(err as Error).message}`);
    }
  });

  document.getElementById("btn-top-reg-pk")?.addEventListener("click", handleRegisterPasskey);
  document.getElementById("btn-reg-pk")?.addEventListener("click", handleRegisterPasskey);
  document.getElementById("btn-refresh")?.addEventListener("click", () => void loadAll());
  document.getElementById("btn-notify")?.addEventListener("click", async () => {
    const perm = await Notification.requestPermission();
    showToast(`Desktop notifications: ${perm}`);
    render();
  });
  document.getElementById("btn-logout")?.addEventListener("click", async () => {
    await api("/v1/admin/auth/logout", { method: "POST" });
    sse?.close();
    sse = null;
    await loadAll();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tab = btn.dataset.tab as TabId;
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-approve-pk]").forEach((b) => {
    b.addEventListener("click", () => void approveWithPasskey(b.dataset.approvePk!));
  });
  document.querySelectorAll<HTMLButtonElement>("[data-approve-session]").forEach((b) => {
    b.addEventListener("click", () => void approveWithSession(b.dataset.approveSession!));
  });
  document.querySelectorAll<HTMLButtonElement>("[data-reject]").forEach((b) => {
    b.addEventListener("click", () => void rejectGrant(b.dataset.reject!));
  });
  document.querySelectorAll<HTMLButtonElement>("[data-revoke]").forEach((b) => {
    b.addEventListener("click", () => void revokeGrant(b.dataset.revoke!));
  });
  document.querySelectorAll<HTMLButtonElement>("[data-revoke-env]").forEach((b) => {
    b.addEventListener("click", () => void revokeEnv(b.dataset.revokeEnv!));
  });

  document.getElementById("form-secret")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const sel = (document.getElementById("sec-provider") as HTMLSelectElement).value;
    const customId = (document.getElementById("sec-custom-id") as HTMLInputElement).value.trim();
    const providerId = sel === "custom" || customId ? customId || sel : sel;
    const rawValue = (document.getElementById("sec-raw") as HTMLInputElement).value.trim();
    const baseUrlOverride = (document.getElementById("sec-baseurl") as HTMLInputElement).value.trim() || null;
    try {
      await api("/v1/admin/secrets", {
        method: "POST",
        body: JSON.stringify({ providerId, rawValue, baseUrlOverride }),
      });
      showToast(`Encrypted & saved secret for ${providerId}`);
      await loadAll();
    } catch (err) {
      showToast(`Failed: ${(err as Error).message}`);
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-del-secret]").forEach((b) => {
    b.addEventListener("click", async () => {
      await api(`/v1/admin/secrets/${encodeURIComponent(b.dataset.delSecret!)}`, { method: "DELETE" });
      showToast(`Deleted secret ${b.dataset.delSecret}`);
      await loadAll();
    });
  });

  document.getElementById("form-notify")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const provider = (document.getElementById("ntf-provider") as HTMLSelectElement).value;
    const name = (document.getElementById("ntf-name") as HTMLInputElement).value.trim();
    const webhookUrl = (document.getElementById("ntf-url") as HTMLInputElement).value.trim();
    const secret = (document.getElementById("ntf-secret") as HTMLInputElement).value.trim() || null;
    const minRiskLevel = (document.getElementById("ntf-risk") as HTMLSelectElement).value;
    const events = [...document.querySelectorAll<HTMLInputElement>('input[name="ntf-ev"]:checked')].map((el) => el.value);
    try {
      await api("/v1/admin/notifications", {
        method: "POST",
        body: JSON.stringify({ provider, name, webhookUrl, secret, minRiskLevel, events }),
      });
      showToast(`Saved ${provider} IM channel: ${name}`);
      await loadAll();
    } catch (err) {
      showToast(`Failed: ${(err as Error).message}`);
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-test-ntf]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await api(`/v1/admin/notifications/${encodeURIComponent(b.dataset.testNtf!)}/test`, { method: "POST" });
        showToast("Test approval card delivered successfully!");
      } catch (err) {
        showToast(`Test card failed: ${(err as Error).message}`);
      }
      await loadAll();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-del-ntf]").forEach((b) => {
    b.addEventListener("click", async () => {
      await api(`/v1/admin/notifications/${encodeURIComponent(b.dataset.delNtf!)}`, { method: "DELETE" });
      showToast("Deleted IM channel");
      await loadAll();
    });
  });

  document.getElementById("form-oidc")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = (document.getElementById("oidc-name") as HTMLInputElement).value.trim();
    const repositoryPattern = (document.getElementById("oidc-repo") as HTMLInputElement).value.trim();
    const refPattern = (document.getElementById("oidc-ref") as HTMLInputElement).value.trim();
    const allowedProviders = (document.getElementById("oidc-providers") as HTMLInputElement).value.split(",").map((s) => s.trim()).filter(Boolean);
    const allowedScopes = (document.getElementById("oidc-scopes") as HTMLInputElement).value.split(",").map((s) => s.trim()).filter(Boolean);
    const maxTtlSeconds = Number((document.getElementById("oidc-ttl") as HTMLInputElement).value || 1800);
    try {
      await api("/v1/ci/policies", {
        method: "POST",
        body: JSON.stringify({ name, repositoryPattern, refPattern, allowedProviders, allowedScopes, maxTtlSeconds }),
      });
      showToast(`Saved OIDC policy: ${name}`);
      await loadAll();
    } catch (err) {
      showToast(`Failed: ${(err as Error).message}`);
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-del-oidc]").forEach((b) => {
    b.addEventListener("click", async () => {
      await api(`/v1/ci/policies/${encodeURIComponent(b.dataset.delOidc!)}`, { method: "DELETE" });
      showToast("Deleted OIDC policy");
      await loadAll();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-del-pk]").forEach((b) => {
    b.addEventListener("click", async () => {
      await api(`/v1/admin/passkeys/${encodeURIComponent(b.dataset.delPk!)}`, { method: "DELETE" });
      showToast("Passkey removed");
      await loadAll();
    });
  });
}

void loadAll();
