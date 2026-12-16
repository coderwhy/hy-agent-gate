import {
  generateCheckCode,
  hashCanonicalIntent,
  isWebAuthnAvailable,
  performRealBrowserPasskeySign,
  randomHex,
  signPlaygroundGrantJwt,
  verifyPlaygroundJwt,
  type PlaygroundIntent,
} from "./crypto-demo.js";

type RiskLevel = "low" | "medium" | "high";
type ImType = "feishu" | "wecom" | "dingtalk" | "slack";

interface AuditEntry {
  time: string;
  event: string;
  status: string;
  detail: string;
}

interface Preset {
  id: string;
  label: string;
  agentName: string;
  mode: PlaygroundIntent["mode"];
  providers: string[];
  scopes: string[];
  maxUsd: number;
  ttlSeconds: number;
  reason: string;
}

const PRESETS: Preset[] = [
  {
    id: "dev-llm",
    label: "🟢 日常写代码 ($5上限)",
    agentName: "claude-code",
    mode: "sandbox",
    providers: ["deepseek", "openai"],
    scopes: ["llm:infer"],
    maxUsd: 5.0,
    ttlSeconds: 7200,
    reason: "在隔离沙箱修复订单结算单测并提交 PR",
  },
  {
    id: "cloud-read",
    label: "🟡 云环境只读排查",
    agentName: "codex-cloud",
    mode: "cloud-first-party",
    providers: ["anthropic", "cloudflare"],
    scopes: ["llm:infer", "cloudflare:workers:read"],
    maxUsd: 8.0,
    ttlSeconds: 14400,
    reason: "排查线上 Worker 报错日志（仅申请只读权限）",
  },
  {
    id: "ci-prod",
    label: "🔴 CI 生产发版 (高风险)",
    agentName: "ci:coderwhy/web-app",
    mode: "ci-oidc",
    providers: ["cloudflare"],
    scopes: ["cloudflare:workers:deploy"],
    maxUsd: 2.0,
    ttlSeconds: 900,
    reason: "GitHub Actions OIDC 发布 main 分支 (sha: 8f3a1c2)",
  },
];

interface PipelineState {
  verify: "idle" | "pass" | "fail";
  revocation: "idle" | "pass" | "fail";
  scope: "idle" | "pass" | "fail";
  budget: "idle" | "pass" | "fail";
  inject: "idle" | "pass" | "fail";
  lastCode: number | null;
  lastMsg: string;
}

const state = {
  presetId: "dev-llm",
  form: {
    agentName: PRESETS[0].agentName,
    environmentId: `sandbox-${randomHex(3)}`,
    mode: PRESETS[0].mode as PlaygroundIntent["mode"],
    providersStr: PRESETS[0].providers.join(","),
    scopesStr: PRESETS[0].scopes.join(","),
    maxUsd: PRESETS[0].maxUsd,
    ttlSeconds: PRESETS[0].ttlSeconds,
    reason: PRESETS[0].reason,
  },
  grant: null as {
    intent: PlaygroundIntent;
    checkCode: string;
    riskLevel: RiskLevel;
    riskReasons: string[];
    requestHash: string;
    challengeBytes: Uint8Array;
    status: "pending" | "approved" | "rejected" | "revoked";
    token: string | null;
    jwtAlg: string | null;
    jwtPayload: Record<string, unknown> | null;
    approvedBy: string | null;
    spentUsd: number;
    requestCount: number;
  } | null,
  imTab: "feishu" as ImType,
  budgetAlertPushed: false,
  failClosedSimulated: false,
  loopRunning: false,
  terminalLines: [
    { cls: "dim", text: "# 这是一个 100% 运行在浏览器里的交互式演练场（真实 Web Crypto 签名）" },
    { cls: "dim", text: "# 沙箱中没有任何真实 API Key — 点击上方「① 发起 Grant 权限申请」开始体验" },
  ] as Array<{ cls: string; text: string }>,
  pipeline: {
    verify: "idle",
    revocation: "idle",
    scope: "idle",
    budget: "idle",
    inject: "idle",
    lastCode: null,
    lastMsg: "等待云端 Agent 携带 Grant Token 发起请求...",
  } as PipelineState,
  audit: [] as AuditEntry[],
  toast: null as string | null,
};

let toastTimer: number | null = null;

function esc(s: unknown): string {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function nowTime(): string {
  return new Date().toLocaleTimeString("zh-CN", { hour12: false });
}

function showToast(msg: string) {
  state.toast = msg;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = null;
    render();
  }, 4000);
  render();
}

function pushTerm(cls: string, text: string) {
  state.terminalLines.push({ cls, text });
  if (state.terminalLines.length > 40) state.terminalLines.shift();
}

function pushAudit(event: string, status: string, detail: string) {
  state.audit.unshift({ time: nowTime(), event, status, detail });
  if (state.audit.length > 30) state.audit.pop();
}

function assessRisk(providers: string[], scopes: string[], maxUsd: number, mode: string): { level: RiskLevel; reasons: string[] } {
  const reasons: string[] = [];
  let level: RiskLevel = "low";
  const elevate = (next: RiskLevel, r: string) => {
    reasons.push(r);
    if (next === "high") level = "high";
    else if (next === "medium" && level === "low") level = "medium";
  };
  if (mode === "ci-oidc") elevate("high", "CI/CD 生产发布令牌");
  if (providers.some((p) => ["cloudflare", "github"].includes(p))) elevate("high", "包含基础设施写/读接口");
  if (scopes.some((s) => /:(write|deploy|admin)$/i.test(s))) elevate("high", "请求了写/部署高危权限");
  if (maxUsd > 25) elevate("high", `高预算上限 ($${maxUsd.toFixed(2)})`);
  else if (maxUsd > 5) elevate("medium", `较高预算上限 ($${maxUsd.toFixed(2)})`);
  if (reasons.length === 0) reasons.push("短期限额大模型推理请求");
  return { level, reasons };
}

function applyPreset(id: string) {
  const p = PRESETS.find((x) => x.id === id);
  if (!p) return;
  state.presetId = id;
  state.form = {
    agentName: p.agentName,
    environmentId: `${p.mode === "ci-oidc" ? "ci" : "sandbox"}-${randomHex(3)}`,
    mode: p.mode,
    providersStr: p.providers.join(","),
    scopesStr: p.scopes.join(","),
    maxUsd: p.maxUsd,
    ttlSeconds: p.ttlSeconds,
    reason: p.reason,
  };
  render();
}

async function handleRequestGrant() {
  const providers = state.form.providersStr.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const scopes = state.form.scopesStr.split(",").map((s) => s.trim()).filter(Boolean);
  if (providers.length === 0) {
    showToast("请至少填写一个 Provider");
    return;
  }

  const intent: PlaygroundIntent = {
    grantId: `gr_${randomHex(6)}`,
    agentName: state.form.agentName.trim() || "claude-code",
    environmentId: state.form.environmentId.trim() || `sandbox-${randomHex(3)}`,
    mode: state.form.mode,
    providers,
    scopes: scopes.length ? scopes : ["llm:infer"],
    reason: state.form.reason.trim() || "Cloud coding task",
    ttlSeconds: Number(state.form.ttlSeconds) || 7200,
    maxUsd: Math.max(0.5, Number(state.form.maxUsd) || 5),
  };

  const { hex, challengeBytes } = await hashCanonicalIntent(intent);
  const checkCode = generateCheckCode();
  const risk = assessRisk(intent.providers, intent.scopes, intent.maxUsd, intent.mode);

  state.grant = {
    intent,
    checkCode,
    riskLevel: risk.level,
    riskReasons: risk.reasons,
    requestHash: hex,
    challengeBytes,
    status: "pending",
    token: null,
    jwtAlg: null,
    jwtPayload: null,
    approvedBy: null,
    spentUsd: 0,
    requestCount: 0,
  };
  state.budgetAlertPushed = false;
  state.pipeline = {
    verify: "idle",
    revocation: "idle",
    scope: "idle",
    budget: "idle",
    inject: "idle",
    lastCode: null,
    lastMsg: "等待开发者在中间面板点击 IM 卡片并完成 Touch ID 签批...",
  };

  pushTerm("cyan", `$ hy-agent-gate run --providers ${providers.join(",")} --max-usd ${intent.maxUsd} -- claude`);
  pushTerm("warn", `[hy-agent-gate] Check code: ${checkCode} (${risk.level.toUpperCase()} risk)`);
  pushTerm("dim", `[hy-agent-gate] Waiting for Touch ID / Passkey approval...`);
  pushAudit("grant.requested", "201", `${intent.agentName} 申请 ${providers.join(",")} (上限 $${intent.maxUsd.toFixed(2)})`);
  pushAudit("notification.sent", "200", `已向 ${state.imTab} 推送审批卡片 [${checkCode}]`);
  showToast(`已生成审批请求 ${checkCode}，请在中间面板签批`);
  render();
}

async function handleApprove(useRealWebAuthn: boolean) {
  const g = state.grant;
  if (!g || g.status !== "pending") return;

  let approverLabel = "Simulated Passkey (Demo)";
  if (useRealWebAuthn) {
    try {
      const res = await performRealBrowserPasskeySign(g.challengeBytes);
      approverLabel = `真实 Touch ID / Passkey (${res.credentialIdShort}…)`;
      pushAudit("webauthn.verified", "200", `生物识别签名校验通过 (${res.authenticatorDataBytes}B, 绑定 SHA-256)`);
    } catch (err) {
      showToast(`原生 WebAuthn 未完成：${(err as Error).message}（可改用「模拟 Passkey 签批」）`);
      return;
    }
  } else {
    pushAudit("webauthn.simulated", "200", `模拟 Passkey 签署精确意图 SHA-256 (${g.requestHash.slice(0, 12)}…)`);
  }

  const signed = await signPlaygroundGrantJwt(g.intent, g.requestHash);
  g.status = "approved";
  g.token = signed.token;
  g.jwtAlg = signed.alg;
  g.jwtPayload = signed.payload;
  g.approvedBy = approverLabel;

  pushTerm("ok", `[hy-agent-gate] Approved by ${approverLabel}!`);
  pushTerm("ok", `export OPENAI_BASE_URL=https://gate.demo/proxy/openai`);
  pushTerm("ok", `export OPENAI_API_KEY=${signed.token.slice(0, 34)}... (短期令牌，无真 Key)`);
  pushAudit("grant.approved", "200", `签发 ${signed.alg} 短期令牌 (${g.intent.grantId})`);
  showToast("签批通过！云沙箱已拿到短期 Grant Token，可去右侧测试代理与 402 熔断");
  render();
}

function handleReject() {
  const g = state.grant;
  if (!g || g.status !== "pending") return;
  g.status = "rejected";
  pushTerm("err", `[hy-agent-gate] Grant ${g.intent.grantId} rejected by owner.`);
  pushAudit("grant.rejected", "200", `拒绝了 ${g.intent.agentName} 的权限请求`);
  showToast("已拒绝该权限请求");
  render();
}

function handleRevoke() {
  const g = state.grant;
  if (!g) return;
  g.status = "revoked";
  pushTerm("err", `[hy-agent-gate] Grant ${g.intent.grantId} revoked immediately!`);
  pushAudit("grant.revoked", "200", `立即吊销 ${g.intent.grantId} (环境 ${g.intent.environmentId})`);
  showToast("已秒级吊销该 Grant！再次发起代理请求将返回 401");
  render();
}

async function simulateProxyCall(kind: "llm" | "write_probe") {
  const g = state.grant;
  if (!g || !g.token) {
    showToast("请先发起申请并完成签批，拿到 Grant Token 后再调用代理");
    return false;
  }

  const targetProvider = kind === "write_probe" ? "cloudflare" : g.intent.providers[0];
  const method = kind === "write_probe" ? "POST" : "POST";
  const path = kind === "write_probe" ? "/proxy/cloudflare/accounts/demo/workers" : `/proxy/${targetProvider}/chat/completions`;

  // Step 1: Real Web Crypto offline signature verify
  const sigOk = await verifyPlaygroundJwt(g.token);
  if (!sigOk) {
    state.pipeline = { verify: "fail", revocation: "idle", scope: "idle", budget: "idle", inject: "idle", lastCode: 401, lastMsg: "401 invalid_signature" };
    render();
    return false;
  }

  // Step 2: Fail-Closed & Revocation guard
  if (state.failClosedSimulated) {
    state.pipeline = { verify: "pass", revocation: "fail", scope: "idle", budget: "idle", inject: "idle", lastCode: 503, lastMsg: "503 revocation_list_stale_fail_closed (吊销表失联，拒绝放行)" };
    pushTerm("err", `POST ${path} -> HTTP 503 Fail-Closed! 吊销列表超时失联，网关拒绝所有请求`);
    pushAudit("proxy.fail_closed", "503", `吊销存储失联，触发 Fail-Closed 保护`);
    render();
    return false;
  }

  if (g.status === "revoked") {
    state.pipeline = { verify: "pass", revocation: "fail", scope: "idle", budget: "idle", inject: "idle", lastCode: 401, lastMsg: "401 grant_revoked (令牌已吊销)" };
    pushTerm("err", `POST ${path} -> HTTP 401 grant_revoked`);
    pushAudit("proxy.revoked_block", "401", `拦截已吊销令牌 ${g.intent.grantId}`);
    render();
    return false;
  }

  // Step 3: Scope & Provider isolation
  if (kind === "write_probe") {
    const hasCf = g.intent.providers.includes("cloudflare");
    const hasWrite = g.intent.scopes.some((s) => /cloudflare:(workers:)?(write|deploy|admin|\*)/i.test(s));
    if (!hasCf || !hasWrite) {
      state.pipeline = { verify: "pass", revocation: "pass", scope: "fail", budget: "idle", inject: "idle", lastCode: 403, lastMsg: "403 forbidden (未授予 cloudflare 写/部署权限)" };
      pushTerm("err", `POST ${path} -> HTTP 403 Forbidden (越权写操作被网关拦截)`);
      pushAudit("proxy.denied", "403", `拦截越权写操作 ${method} ${path}`);
      showToast("越权写操作已被网关 403 拦截！");
      render();
      return false;
    }
  }

  // Step 4: Hard USD Budget Cap Cutoff (402)
  if (g.spentUsd >= g.intent.maxUsd) {
    state.pipeline = { verify: "pass", revocation: "pass", scope: "pass", budget: "fail", inject: "idle", lastCode: 402, lastMsg: `402 budget_exceeded ($${g.spentUsd.toFixed(2)} / $${g.intent.maxUsd.toFixed(2)} 触发硬熔断！)` };
    pushTerm("err", `POST ${path} -> HTTP 402 Payment Required [budget_exceeded: $${g.spentUsd.toFixed(2)} >= $${g.intent.maxUsd.toFixed(2)}]`);
    pushAudit("proxy.budget_exceeded", "402", `已花费 $${g.spentUsd.toFixed(2)} 触达上限 $${g.intent.maxUsd.toFixed(2)}，已推送 IM 熔断告警`);
    state.budgetAlertPushed = true;
    showToast("触发 402 预算硬熔断！Agent 已被强制止损，并向 IM 群发出告警卡片");
    render();
    return false;
  }

  // Step 5: Strip Grant Token -> Inject AES-GCM decrypted real secret -> Stream response + record cost
  const deltaUsd = kind === "write_probe" ? 0.1 : Number((g.intent.maxUsd * 0.28 + 0.12).toFixed(2));
  g.spentUsd = Number((g.spentUsd + deltaUsd).toFixed(2));
  g.requestCount += 1;

  const isCn = ["deepseek", "dashscope", "ark", "moonshot", "zhipu"].includes(targetProvider);
  const routeNote = isCn ? "国内直连" : "海外代理通道";

  state.pipeline = {
    verify: "pass",
    revocation: "pass",
    scope: "pass",
    budget: "pass",
    inject: "pass",
    lastCode: 200,
    lastMsg: `200 OK · 内存换入 AES-GCM 真 Key (${routeNote}) · 本次 $${deltaUsd.toFixed(2)}`,
  };

  pushTerm("ok", `POST ${path} -> 200 OK [剥离 ag_xxx -> 注入真 Key -> ${routeNote}] (+$${deltaUsd.toFixed(2)})`);
  pushAudit("proxy.request", "200", `${targetProvider} (${routeNote}) · 累计 $${g.spentUsd.toFixed(2)} / $${g.intent.maxUsd.toFixed(2)}`);
  render();
  return true;
}

async function simulateRunawayLoop() {
  if (state.loopRunning) return;
  if (!state.grant || state.grant.status !== "approved") {
    showToast("请先批准 Grant 再模拟 Agent 死循环");
    return;
  }
  state.loopRunning = true;
  render();
  pushTerm("warn", "[agent] 进入异常死循环重试测试，连续高频调用模型...");
  for (let i = 0; i < 8; i++) {
    const ok = await simulateProxyCall("llm");
    if (!ok) break;
    await new Promise((r) => setTimeout(r, 420));
  }
  state.loopRunning = false;
  render();
}

function renderImCard(): string {
  const g = state.grant;
  if (!g) {
    return `<div class="empty-hint">👈 点击左侧 <strong>「① 发起 Grant 权限申请」</strong>，这里将实时渲染飞书 / 企业微信 / 钉钉 / Slack 审批卡片。</div>`;
  }

  const imNames: Record<ImType, string> = {
    feishu: "飞书 Interactive 卡片 · HMAC-SHA256",
    wecom: "企业微信 template_card",
    dingtalk: "钉钉 ActionCard · URL 加签",
    slack: "Slack Block Kit",
  };
  const riskText = g.riskLevel === "high" ? "🔴 高风险 HIGH" : g.riskLevel === "medium" ? "🟡 中风险 MEDIUM" : "🟢 低风险 LOW";

  let alertCard = "";
  if (state.budgetAlertPushed) {
    alertCard = `
      <div class="im-card">
        <div class="im-card-header alert">
          <span>💸 预算熔断告警 (HTTP 402)</span>
          <span>${esc(imNames[state.imTab].split(" ")[0])}</span>
        </div>
        <div class="im-card-body">
          <div class="kv"><span>触发 Grant</span><code>${esc(g.intent.grantId)}</code></div>
          <div class="kv"><span>消费 / 上限</span><strong style="color:var(--red);">$${g.spentUsd.toFixed(2)} / $${g.intent.maxUsd.toFixed(2)}</strong></div>
          <div class="kv"><span>网关动作</span><span>已拒绝后续调用，Agent 死循环已强制止损</span></div>
        </div>
      </div>
    `;
  }

  return `
    ${alertCard}
    <div class="im-card">
      <div class="im-card-header ${g.riskLevel}">
        <span>${riskText} · 审批请求 ${esc(g.checkCode)}</span>
        <span style="font-size:11px;opacity:0.9;">${esc(imNames[state.imTab])}</span>
      </div>
      <div class="im-card-body">
        <div style="margin-bottom:8px;padding:7px 9px;background:var(--surface-soft);border-radius:8px;border-left:3px solid var(--indigo);">
          <strong>申请理由：</strong>${esc(g.intent.reason)}
        </div>
        <div class="kv"><span>Agent / 模式</span><code>${esc(g.intent.agentName)} (${esc(g.intent.mode)})</code></div>
        <div class="kv"><span>Provider</span><code>${esc(g.intent.providers.join(", "))}</code></div>
        <div class="kv"><span>权限 Scope</span><code>${esc(g.intent.scopes.join(", "))}</code></div>
        <div class="kv"><span>预算上限 / 有效期</span><strong>$${g.intent.maxUsd.toFixed(2)} · ${Math.round(g.intent.ttlSeconds / 60)} 分钟</strong></div>
        <div class="kv"><span>当前状态</span><strong>${esc(g.status.toUpperCase())}</strong></div>
      </div>
    </div>
  `;
}

function render() {
  const g = state.grant;
  const s1 = g ? "done" : "active";
  const s2 = !g ? "" : g.status === "pending" ? "active" : g.status === "approved" ? "done" : "alert";
  const s3 = g?.status === "approved" && !state.budgetAlertPushed ? "active" : state.budgetAlertPushed ? "done" : "";
  const s4 = state.budgetAlertPushed || g?.status === "revoked" || state.failClosedSimulated ? "alert" : "";

  const pct = g ? Math.min(100, Math.round((g.spentUsd / g.intent.maxUsd) * 100)) : 0;
  const barColor = pct >= 100 ? "#e11d48" : pct >= 70 ? "#f59e0b" : "#10b981";
  const webAuthnReady = isWebAuthnAvailable();

  const root = document.getElementById("app")!;
  root.innerHTML = `
    <div class="wrap">
      <header class="nav">
        <div class="brand">
          <div class="logo">HY</div>
          <div>
            <h1>hy-agent-gate · 交互式零信任 Playground</h1>
            <p>纯前端 0 部署体验：云端 Agent 申领 Grant → IM 审批卡片 → Touch ID 签批 → 402 预算熔断</p>
          </div>
        </div>
        <div class="nav-right">
          <span class="tag green">纯浏览器 Web Crypto 真实签验</span>
          <a class="btn sm" href="https://github.com/coderwhy/hy-agent-gate" target="_blank" rel="noreferrer">⭐ GitHub 源码</a>
          <a class="btn primary sm" href="https://github.com/coderwhy/hy-agent-gate/blob/main/README.zh-CN.md" target="_blank" rel="noreferrer">1 分钟私有部署 →</a>
        </div>
      </header>

      <section class="stepper">
        <div class="step-pill ${s1}">
          <div class="step-idx">1</div>
          <div class="step-txt"><strong>云端 Agent 申领 Grant</strong><span>零明文 Key，仅声明权限与预算</span></div>
        </div>
        <div class="step-pill ${s2}">
          <div class="step-idx">2</div>
          <div class="step-txt"><strong>IM 弹卡 + Touch ID 签批</strong><span>WebAuthn 绑定精确请求哈希</span></div>
        </div>
        <div class="step-pill ${s3}">
          <div class="step-idx">3</div>
          <div class="step-txt"><strong>代理换真 Key &amp; 实时记账</strong><span>离线验签 + 读写隔离 + 国内外分流</span></div>
        </div>
        <div class="step-pill ${s4}">
          <div class="step-idx">4</div>
          <div class="step-txt"><strong>402 熔断 / 吊销 / Fail-Closed</strong><span>防死循环烧钱，一键秒级止损</span></div>
        </div>
      </section>

      <main class="grid-3">
        <!-- PANEL 1: CLOUD AGENT SANDBOX -->
        <section class="panel p-sky">
          <div class="panel-head">
            <div>
              <h2>① 云端 Agent 沙箱</h2>
              <p>选择场景或自定义权限，沙箱内不存任何真实 API Key</p>
            </div>
            <span class="tag sky">无真 Key 环境</span>
          </div>

          <div class="presets">
            ${PRESETS.map(
              (p) => `<button class="preset-btn ${state.presetId === p.id ? "selected" : ""}" data-preset="${p.id}">${esc(p.label)}</button>`,
            ).join("")}
          </div>

          <div class="row-2">
            <div class="field">
              <label>Agent 名称</label>
              <input id="f-agent" value="${esc(state.form.agentName)}" />
            </div>
            <div class="field">
              <label>预算硬上限 (USD)</label>
              <input id="f-maxusd" type="number" step="0.5" min="0.5" value="${esc(state.form.maxUsd)}" />
            </div>
          </div>

          <div class="row-2">
            <div class="field">
              <label>Providers (逗号分隔)</label>
              <input id="f-providers" value="${esc(state.form.providersStr)}" />
            </div>
            <div class="field">
              <label>Scopes (权限)</label>
              <input id="f-scopes" value="${esc(state.form.scopesStr)}" />
            </div>
          </div>

          <div class="field">
            <label>申请理由（将展示在 IM 卡片与签名页）</label>
            <input id="f-reason" value="${esc(state.form.reason)}" />
          </div>

          <button id="btn-request" class="btn primary full">🚀 ① 发起 Grant 权限申请</button>

          <div class="terminal" id="term-box">
            ${state.terminalLines.map((l) => `<div class="${l.cls}">${esc(l.text)}</div>`).join("")}
          </div>
        </section>

        <!-- PANEL 2: IM CARD & DESKTOP TOUCH ID -->
        <section class="panel p-amber">
          <div class="panel-head">
            <div>
              <h2>② IM 审批卡片 &amp; 电脑端签批</h2>
              <p>模拟团队群推送卡片，点一下直达 Touch ID 意图签批</p>
            </div>
            <span class="tag amber">精确意图签名</span>
          </div>

          <div class="im-tabs">
            <button class="im-tab ${state.imTab === "feishu" ? "active" : ""}" data-im="feishu">飞书卡片</button>
            <button class="im-tab ${state.imTab === "wecom" ? "active" : ""}" data-im="wecom">企业微信</button>
            <button class="im-tab ${state.imTab === "dingtalk" ? "active" : ""}" data-im="dingtalk">钉钉加签</button>
            <button class="im-tab ${state.imTab === "slack" ? "active" : ""}" data-im="slack">Slack</button>
          </div>

          ${renderImCard()}

          ${
            g && g.status === "pending"
              ? `
            <div class="approve-box">
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <strong style="font-size:13.5px;color:#5b21b6;">🔐 桌面端精确意图确认</strong>
                <span class="tag violet">核验码 ${esc(g.checkCode)}</span>
              </div>
              <div class="hash-box">SHA-256 Challenge: ${esc(g.requestHash.slice(0, 44))}…</div>
              <div style="font-size:11.5px;color:#64748b;margin-bottom:8px;">
                风险备注：${g.riskReasons.map(esc).join(" · ")}
              </div>
              <div class="btn-stack">
                ${
                  webAuthnReady
                    ? `<button id="btn-approve-real" class="btn violet full">👆 用本机 Touch ID / Passkey 签批（真实 WebAuthn）</button>`
                    : ""
                }
                <button id="btn-approve-sim" class="btn green full">⚡ 一键模拟 Passkey 签批（极速体验）</button>
                <button id="btn-reject" class="btn danger full">⛔ 拒绝本次申请</button>
              </div>
            </div>
          `
              : g && g.status === "approved"
                ? `<div class="approve-box" style="background:#ecfdf5;border-color:#6ee7b7;">
                     <strong style="color:#047857;">✅ 已签批放行</strong>
                     <p style="font-size:12px;color:#334155;margin-top:4px;">审批方式：${esc(g.approvedBy)}</p>
                     <p style="font-size:12px;color:#334155;margin-top:2px;">令牌算法：<code>${esc(g.jwtAlg)}</code> · 现在可在右侧面板触发真实代理调用与 402 熔断！</p>
                   </div>`
                : ""
          }
        </section>

        <!-- PANEL 3: ZERO-TRUST PROXY & 402 CIRCUIT BREAKER -->
        <section class="panel p-green">
          <div class="panel-head">
            <div>
              <h2>③ 零信任代理 &amp; 402 硬熔断</h2>
              <p>实时观测 5 步安全流水线、预算进度与 Fail-Closed</p>
            </div>
            <span class="tag ${state.pipeline.lastCode === 200 ? "green" : state.pipeline.lastCode ? "red" : "indigo"}">
              ${state.pipeline.lastCode ? `HTTP ${state.pipeline.lastCode}` : "待命"}
            </span>
          </div>

          <div class="gauge-card">
            <div class="gauge-top">
              <span style="font-size:12px;font-weight:700;color:var(--muted);">实时预算消耗（${g?.requestCount ?? 0} 次调用）</span>
              <span class="gauge-nums" style="color:${barColor};">
                $${(g?.spentUsd ?? 0).toFixed(2)} / $${(g?.intent.maxUsd ?? state.form.maxUsd).toFixed(2)}
              </span>
            </div>
            <div class="bar-track">
              <div class="bar-fill" style="width:${pct}%;background:${barColor};"></div>
            </div>
          </div>

          <div class="pipeline">
            <div class="pipe-step ${state.pipeline.verify}"><span>① 离线 JWT 非对称验签 (${esc(g?.jwtAlg ?? "EdDSA")})</span><span>${state.pipeline.verify === "pass" ? "✓ PASS" : state.pipeline.verify === "fail" ? "✕ FAIL" : "—"}</span></div>
            <div class="pipe-step ${state.pipeline.revocation}"><span>② 吊销检查 &amp; Fail-Closed 守护</span><span>${state.pipeline.revocation === "pass" ? "✓ PASS" : state.pipeline.revocation === "fail" ? "✕ BLOCK" : "—"}</span></div>
            <div class="pipe-step ${state.pipeline.scope}"><span>③ Provider 与读写 Scope 隔离</span><span>${state.pipeline.scope === "pass" ? "✓ PASS" : state.pipeline.scope === "fail" ? "✕ 403" : "—"}</span></div>
            <div class="pipe-step ${state.pipeline.budget}"><span>④ 美元预算硬上限检查</span><span>${state.pipeline.budget === "pass" ? "✓ OK" : state.pipeline.budget === "fail" ? "💸 402 熔断" : "—"}</span></div>
            <div class="pipe-step ${state.pipeline.inject}"><span>⑤ 剥离 Token → 内存注入真 Key 转发</span><span>${state.pipeline.inject === "pass" ? "✓ 200 SSE" : "—"}</span></div>
          </div>

          <div style="font-size:12px;color:#334155;background:var(--surface-soft);padding:8px 10px;border-radius:8px;margin-bottom:10px;">
            ${esc(state.pipeline.lastMsg)}
          </div>

          <div class="btn-stack">
            <button id="btn-call-llm" class="btn green full" ${!g || !g.token ? "disabled" : ""}>⚡ 发送 1 次模型推理请求（体验换钥与扣费）</button>
            <button id="btn-runaway" class="btn amber full" ${!g || !g.token || state.loopRunning ? "disabled" : ""}>🔥 模拟 Agent 死循环（连发直至触发 402 熔断）</button>
            <div class="btn-row">
              <button id="btn-write-probe" class="btn sm" style="flex:1;" ${!g || !g.token ? "disabled" : ""}>🛡️ 测试越权写操作 (403)</button>
              <button id="btn-revoke" class="btn danger sm" style="flex:1;" ${!g || g.status !== "approved" ? "disabled" : ""}>🛑 一键吊销 Grant (401)</button>
            </div>
          </div>

          <label class="toggle-row">
            <span>🚨 模拟吊销存储失联（体验 Fail-Closed 503）</span>
            <input id="chk-failclosed" type="checkbox" ${state.failClosedSimulated ? "checked" : ""} />
          </label>
        </section>
      </main>

      <!-- BOTTOM: LIVE AUDIT TRAIL & JWT PAYLOAD -->
      <section class="bottom-grid">
        <div class="panel">
          <div class="panel-head">
            <div>
              <h2>🧾 实时审计日志（Audit Trail）</h2>
              <p>每次权限申请、IM 推送、Touch ID 签批、代理调用与 402 熔断均完整留痕</p>
            </div>
          </div>
          ${
            state.audit.length === 0
              ? `<div class="empty-hint">暂无审计记录 — 请先在左侧发起一次 Grant 申请。</div>`
              : `<div style="max-height:220px;overflow-y:auto;">
                  <table class="audit-table">
                    <thead><tr><th>时间</th><th>事件</th><th>状态</th><th>详情</th></tr></thead>
                    <tbody>
                      ${state.audit
                        .map(
                          (a) => `
                        <tr>
                          <td class="mono">${esc(a.time)}</td>
                          <td class="mono"><strong>${esc(a.event)}</strong></td>
                          <td class="mono">${esc(a.status)}</td>
                          <td>${esc(a.detail)}</td>
                        </tr>
                      `,
                        )
                        .join("")}
                    </tbody>
                  </table>
                </div>`
          }
        </div>

        <div class="panel">
          <div class="panel-head">
            <div>
              <h2>🔎 Grant Token JWT Claims 检查器</h2>
              <p>对齐 IETF WAG / OAuth jwt-bearer 声明结构（无任何上游明文密钥）</p>
            </div>
          </div>
          <pre class="jwt-pre">${
            g?.jwtPayload
              ? esc(JSON.stringify(g.jwtPayload, null, 2))
              : "// 签批通过后，这里将实时展示真实签名的短期 JWT Payload"
          }</pre>
        </div>
      </section>
    </div>
    ${state.toast ? `<div class="toast">${esc(state.toast)}</div>` : ""}
  `;

  bindEvents();
  const term = document.getElementById("term-box");
  if (term) term.scrollTop = term.scrollHeight;
}

function bindEvents() {
  document.querySelectorAll<HTMLButtonElement>("[data-preset]").forEach((b) => {
    b.addEventListener("click", () => applyPreset(b.dataset.preset!));
  });
  document.querySelectorAll<HTMLButtonElement>("[data-im]").forEach((b) => {
    b.addEventListener("click", () => {
      state.imTab = b.dataset.im as ImType;
      render();
    });
  });

  const syncForm = () => {
    state.form.agentName = (document.getElementById("f-agent") as HTMLInputElement).value;
    state.form.maxUsd = Number((document.getElementById("f-maxusd") as HTMLInputElement).value || 5);
    state.form.providersStr = (document.getElementById("f-providers") as HTMLInputElement).value;
    state.form.scopesStr = (document.getElementById("f-scopes") as HTMLInputElement).value;
    state.form.reason = (document.getElementById("f-reason") as HTMLInputElement).value;
  };

  document.getElementById("btn-request")?.addEventListener("click", () => {
    syncForm();
    void handleRequestGrant();
  });
  document.getElementById("btn-approve-real")?.addEventListener("click", () => void handleApprove(true));
  document.getElementById("btn-approve-sim")?.addEventListener("click", () => void handleApprove(false));
  document.getElementById("btn-reject")?.addEventListener("click", () => handleReject());
  document.getElementById("btn-call-llm")?.addEventListener("click", () => void simulateProxyCall("llm"));
  document.getElementById("btn-runaway")?.addEventListener("click", () => void simulateRunawayLoop());
  document.getElementById("btn-write-probe")?.addEventListener("click", () => void simulateProxyCall("write_probe"));
  document.getElementById("btn-revoke")?.addEventListener("click", () => handleRevoke());
  document.getElementById("chk-failclosed")?.addEventListener("change", (e) => {
    state.failClosedSimulated = (e.target as HTMLInputElement).checked;
    showToast(state.failClosedSimulated ? "已开启 Fail-Closed 失联模拟：代理将返回 503" : "已恢复吊销存储同步");
    render();
  });
}

render();
